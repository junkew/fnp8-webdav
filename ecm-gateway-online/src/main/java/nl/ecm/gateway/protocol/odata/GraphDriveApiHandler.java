package nl.ecm.gateway.protocol.odata;

import java.io.InputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchHit;
import nl.ecm.gateway.core.domain.SearchResult;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.GatewaySearchService;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.DepartmentScope;

/**
 * Implements OASIS OData v4 / Microsoft Graph Files &amp; Folders ({@code /graph/v1.0/drives/...})
 * directly on top of the shared {@link FilteringDavRepository}, {@link EffectivePermissionEvaluator},
 * {@link LockManager}, and {@link GatewaySearchService}.
 *
 * <p>Guarantees consistent RBAC, FileNet ACL, DLP policy, smart-folder, lock, and versioning
 * behavior across WebDAV, REST v1, Microsoft Graph, and SharePoint clients.
 */
@ApplicationScoped
public class GraphDriveApiHandler {

    private static final String FILENET_NS = "urn:filenet:p8:props";
    private static final Pattern CONTENT_RANGE_PATTERN = Pattern.compile(
            "^bytes\\s++(\\d++)-(\\d++)/(\\d++)$", Pattern.CASE_INSENSITIVE);
    private static final Pattern SEARCH_FN_PATTERN = Pattern.compile(
            "^search\\(q='([^']*+)'\\)$", Pattern.CASE_INSENSITIVE);

    private final GatewayConfig config;
    private final RepositoryRegistry repositoryRegistry;
    private final AppStateStoreRegistry stateRegistry;
    private final EffectivePermissionEvaluator permissionEvaluator;
    private final LockManager lockManager;
    private final GatewaySearchService searchService;
    private final GraphUploadSessionStore uploadSessions;
    private final ODataRequestDispatcher dispatcher;

    @Inject
    public GraphDriveApiHandler(
            GatewayConfig config,
            RepositoryRegistry repositoryRegistry,
            AppStateStoreRegistry stateRegistry,
            EffectivePermissionEvaluator permissionEvaluator,
            LockManager lockManager,
            GatewaySearchService searchService,
            GraphUploadSessionStore uploadSessions,
            ODataRequestDispatcher dispatcher
    ) {
        this.config = config;
        this.repositoryRegistry = repositoryRegistry;
        this.stateRegistry = stateRegistry;
        this.permissionEvaluator = permissionEvaluator;
        this.lockManager = lockManager;
        this.searchService = searchService;
        this.uploadSessions = uploadSessions;
        this.dispatcher = dispatcher;
    }

    public record ResolvedDrive(String driveId, String displayName, DavPath rootPath) {
    }

    public void listDrives(RoutingContext ctx, GatewayPrincipal principal) {
        String baseUrl = resolveBaseUrl(ctx);
        FilteringDavRepository repo = repositoryRegistry.active();
        List<JsonObject> drives = new ArrayList<>();
        drives.add(GraphDriveItemMapper.toDrive(
                baseUrl,
                config.odata().defaultDriveId(),
                config.odata().defaultDriveName(),
                repo.backendName(),
                "/"
        ));
        for (DepartmentScope scope : stateRegistry.active().listDepartmentScopes()) {
            DavPath scopePath = DavPath.of(scope.rootPath());
            if (!scopePath.isRoot() && repo.find(principal, scopePath).isPresent()) {
                drives.add(GraphDriveItemMapper.toDriveFromScope(baseUrl, scope, repo.backendName()));
            }
        }
        sendODataJson(ctx, 200, GraphDriveItemMapper.collectionEnvelope(
                baseUrl + "/graph/v1.0/$metadata#drives",
                drives,
                drives.size(),
                "true".equalsIgnoreCase(ctx.request().getParam("$count")),
                null,
                null
        ));
    }

    public void getDrive(RoutingContext ctx, GatewayPrincipal principal, String driveId) {
        String baseUrl = resolveBaseUrl(ctx);
        FilteringDavRepository repo = repositoryRegistry.active();
        ResolvedDrive drive = resolveDrive(driveId, repo);
        sendODataJson(ctx, 200, GraphDriveItemMapper.toDrive(
                baseUrl, drive.driveId(), drive.displayName(), repo.backendName(), drive.rootPath().value()
        ));
    }

    public void getItem(RoutingContext ctx, GatewayPrincipal principal, ResolvedDrive drive, DavNode node) {
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.NODE_VIEW_META, node.isCollection());

        FilteringDavRepository repo = repositoryRegistry.active();
        ODataQueryOptions opts = queryOptions(ctx);
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject item = buildDriveItem(baseUrl, drive, node, opts, principal, repo, perms);
        item.put("@odata.context", baseUrl + "/graph/v1.0/$metadata#drives('"
                + GraphDriveItemMapper.encodeSegment(drive.driveId()) + "')/items/$entity");
        sendODataJson(ctx, 200, item);
    }

    public void listChildren(RoutingContext ctx, GatewayPrincipal principal, ResolvedDrive drive, DavNode folder) {
        if (!folder.isCollection()) {
            throw DavException.badRequest("Target item is not a folder: " + folder.path());
        }
        EffectivePermissions parentPerms = permissionEvaluator.evaluate(principal, folder.path());
        enforceRbac(parentPerms, EcmCapability.NODE_VIEW_META, true);

        FilteringDavRepository repo = repositoryRegistry.active();
        ODataQueryOptions opts = queryOptions(ctx);
        if (opts.search() != null && !opts.search().isBlank()) {
            executeSearch(ctx, principal, drive, folder.path(), opts.search(), opts);
            return;
        }

        List<DavNode> rawChildren = repo.queryChildren(
                principal,
                folder.path(),
                ODataFilterEvaluator.extractPushdownHint(opts.filter(), true, true, 5_000)
        );
        List<DavNode> visible = new ArrayList<>();
        for (DavNode child : rawChildren) {
            EffectivePermissions childPerms = permissionEvaluator.evaluate(principal, child.path());
            if (!isAllowed(childPerms, EcmCapability.NODE_VIEW_META, child.isCollection())) {
                continue;
            }
            visible.add(child);
        }

        List<DavNode> filtered = opts.filterAndSort(visible);
        List<DavNode> page = opts.paginate(filtered);
        String baseUrl = resolveBaseUrl(ctx);

        List<JsonObject> items = new ArrayList<>(page.size());
        for (DavNode child : page) {
            EffectivePermissions childPerms = permissionEvaluator.evaluate(principal, child.path());
            items.add(buildDriveItem(baseUrl, drive, child, opts, principal, repo, childPerms));
        }

        String nextLink = buildNextLink(ctx, baseUrl, opts, filtered.size());
        String contextUrl = baseUrl + "/graph/v1.0/$metadata#drives('"
                + GraphDriveItemMapper.encodeSegment(drive.driveId()) + "')/items('"
                + GraphDriveItemMapper.encodeSegment(folder.path().equals(drive.rootPath()) ? "root" : folder.id())
                + "')/children";
        sendODataJson(ctx, 200, GraphDriveItemMapper.collectionEnvelope(
                contextUrl, items, filtered.size(), opts.count(), nextLink, null
        ));
    }

    public void createChild(
            RoutingContext ctx,
            GatewayPrincipal principal,
            ResolvedDrive drive,
            DavNode parentFolder,
            JsonObject body
    ) {
        if (!parentFolder.isCollection()) {
            throw DavException.badRequest("Parent item is not a folder: " + parentFolder.path());
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, parentFolder.path());
        enforceRbac(perms, EcmCapability.NODE_MOVE_COPY, true);

        String rawName = body.getString("name");
        if (rawName == null || rawName.isBlank()) {
            throw DavException.badRequest("Missing required 'name' property");
        }
        String conflictBehavior = body.getString("@microsoft.graph.conflictBehavior", "fail");
        boolean isFolder = body.containsKey("folder") || !body.containsKey("file");

        FilteringDavRepository repo = repositoryRegistry.active();
        DavPath target = resolveTargetWithConflictBehavior(principal, repo, parentFolder.path(), rawName.trim(), conflictBehavior);
        lockManager.assertUnlockedOrTokenValid(parentFolder.path(), extractLockTokens(ctx));

        DavNode created;
        if (isFolder) {
            created = repo.createCollection(principal, target);
        } else {
            String mime = body.getJsonObject("file") != null
                    ? body.getJsonObject("file").getString("mimeType", "application/octet-stream")
                    : "application/octet-stream";
            created = repo.putDocument(principal, target, InputStream.nullInputStream(), 0L, mime, null);
        }

        String baseUrl = resolveBaseUrl(ctx);
        JsonObject item = buildDriveItem(baseUrl, drive, created, queryOptions(ctx), principal, repo,
                permissionEvaluator.evaluate(principal, created.path()));
        sendODataJson(ctx, 201, item);
    }

    public void downloadContent(RoutingContext ctx, GatewayPrincipal principal, DavNode node) throws Exception {
        dispatcher.streamProtectedDownload(ctx, principal, repositoryRegistry.active(), node, "GRAPH");
    }

    public void uploadContent(
            RoutingContext ctx,
            GatewayPrincipal principal,
            ResolvedDrive drive,
            DavPath targetPath,
            Path tempFile
    ) throws Exception {
        if (targetPath.isRoot() || targetPath.equals(drive.rootPath())) {
            throw DavException.badRequest("Cannot upload binary content to drive root");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, targetPath);
        enforceRbac(perms, EcmCapability.DOC_CHECKOUT_CHECKIN, false);

        FilteringDavRepository repo = repositoryRegistry.active();
        Optional<DavNode> existing = repo.find(principal, targetPath);
        existing.ifPresent(n -> verifyIfMatch(ctx, n));

        Set<String> lockTokens = extractLockTokens(ctx);
        lockManager.assertUnlockedOrTokenValid(targetPath, lockTokens);
        lockManager.assertUnlockedOrTokenValid(targetPath.parent(), lockTokens);

        long length = Files.size(tempFile);
        enforceMaxFileSize(repo, principal, targetPath.parent(), length);

        String contentType = ctx.request().getHeader("Content-Type");
        String heldToken = lockTokens.isEmpty() ? null : lockTokens.iterator().next();
        DavDocument saved;
        try (InputStream in = Files.newInputStream(tempFile)) {
            saved = repo.putDocument(principal, targetPath, in, length, contentType, heldToken);
        }

        String baseUrl = resolveBaseUrl(ctx);
        JsonObject item = buildDriveItem(baseUrl, drive, saved, queryOptions(ctx), principal, repo,
                permissionEvaluator.evaluate(principal, saved.path()));
        sendODataJson(ctx, existing.isPresent() ? 200 : 201, item);
    }

    public void patchItem(
            RoutingContext ctx,
            GatewayPrincipal principal,
            ResolvedDrive drive,
            DavNode node,
            JsonObject body
    ) {
        if (node.path().equals(drive.rootPath())) {
            throw DavException.badRequest("Cannot rename or move the drive root");
        }
        verifyIfMatch(ctx, node);
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.NODE_MOVE_COPY, node.isCollection());

        FilteringDavRepository repo = repositoryRegistry.active();
        String newName = body.getString("name");
        JsonObject parentRef = body.getJsonObject("parentReference");

        DavPath targetParent = node.path().parent();
        if (parentRef != null) {
            String targetParentId = parentRef.getString("id");
            String targetParentPath = parentRef.getString("path");
            if (targetParentId != null && !targetParentId.isBlank()) {
                DavNode pNode = resolveItemByIdOrThrow(principal, repo, drive, targetParentId);
                if (!pNode.isCollection()) {
                    throw DavException.badRequest("Target parentReference.id is not a folder");
                }
                targetParent = pNode.path();
            } else if (targetParentPath != null && !targetParentPath.isBlank()) {
                targetParent = resolveParentRefPath(drive, targetParentPath);
            }
        }

        String effectiveName = (newName != null && !newName.isBlank()) ? newName.trim() : node.displayName();
        DavPath dest = targetParent.resolve(effectiveName);
        DavNode updated = node;

        if (!dest.equals(node.path())) {
            Set<String> lockTokens = extractLockTokens(ctx);
            lockManager.assertSubtreeUnlockedOrTokenValid(node.path(), lockTokens);
            lockManager.assertUnlockedOrTokenValid(node.path().parent(), lockTokens);
            lockManager.assertUnlockedOrTokenValid(dest.parent(), lockTokens);

            boolean overwrite = "replace".equalsIgnoreCase(body.getString("@microsoft.graph.conflictBehavior", "fail"));
            repo.move(principal, node.path(), dest, overwrite);
            updated = repo.find(principal, dest).orElse(node);
        }

        JsonObject fields = body.getJsonObject("fields");
        if (fields != null && !fields.isEmpty()) {
            applyFieldsUpdate(principal, repo, updated.path(), fields);
            updated = repo.find(principal, updated.path()).orElse(updated);
        }

        String baseUrl = resolveBaseUrl(ctx);
        sendODataJson(ctx, 200, buildDriveItem(baseUrl, drive, updated, queryOptions(ctx), principal, repo,
                permissionEvaluator.evaluate(principal, updated.path())));
    }

    public void deleteItem(RoutingContext ctx, GatewayPrincipal principal, ResolvedDrive drive, DavNode node) {
        if (node.path().equals(drive.rootPath())) {
            throw DavException.forbidden("Cannot delete the drive root");
        }
        verifyIfMatch(ctx, node);
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.NODE_TRASH_RESTORE, node.isCollection());

        Set<String> lockTokens = extractLockTokens(ctx);
        lockManager.assertSubtreeUnlockedOrTokenValid(node.path(), lockTokens);
        lockManager.assertUnlockedOrTokenValid(node.path().parent(), lockTokens);

        repositoryRegistry.active().delete(principal, node.path());
        lockTokens.forEach(t -> lockManager.unlock(node.path(), t));
        ctx.response().setStatusCode(204).end();
    }

    public void copyItem(
            RoutingContext ctx,
            GatewayPrincipal principal,
            ResolvedDrive drive,
            DavNode source,
            JsonObject body
    ) {
        EffectivePermissions srcPerms = permissionEvaluator.evaluate(principal, source.path());
        enforceRbac(srcPerms, EcmCapability.NODE_VIEW_META, source.isCollection());

        FilteringDavRepository repo = repositoryRegistry.active();
        DavPath destParent = source.path().parent();
        JsonObject parentRef = body.getJsonObject("parentReference");
        if (parentRef != null) {
            String pid = parentRef.getString("id");
            String ppath = parentRef.getString("path");
            if (pid != null && !pid.isBlank()) {
                DavNode pNode = resolveItemByIdOrThrow(principal, repo, drive, pid);
                destParent = pNode.path();
            } else if (ppath != null && !ppath.isBlank()) {
                destParent = resolveParentRefPath(drive, ppath);
            }
        }
        EffectivePermissions dstPerms = permissionEvaluator.evaluate(principal, destParent);
        enforceRbac(dstPerms, EcmCapability.NODE_MOVE_COPY, true);

        String targetName = body.getString("name");
        if (targetName == null || targetName.isBlank()) {
            targetName = source.displayName();
        }
        boolean overwrite = "replace".equalsIgnoreCase(body.getString("@microsoft.graph.conflictBehavior", "fail"));
        DavPath dest = destParent.resolve(targetName.trim());
        if (source.path().equals(dest) || source.path().isAncestorOf(dest)) {
            throw DavException.forbidden("Cannot copy a resource into itself or its descendant");
        }

        Set<String> lockTokens = extractLockTokens(ctx);
        lockManager.assertSubtreeUnlockedOrTokenValid(dest, lockTokens);
        lockManager.assertUnlockedOrTokenValid(dest.parent(), lockTokens);

        repo.copy(principal, source.path(), dest, overwrite);
        DavNode copied = repo.find(principal, dest)
                .orElseThrow(() -> DavException.internalError("Copied item could not be reloaded: " + dest, null));

        String baseUrl = resolveBaseUrl(ctx);
        JsonObject item = buildDriveItem(baseUrl, drive, copied, queryOptions(ctx), principal, repo,
                permissionEvaluator.evaluate(principal, copied.path()));
        ctx.response()
                .setStatusCode(202)
                .putHeader("Location", item.getString("webUrl", baseUrl + "/graph/v1.0/drives/" + drive.driveId()))
                .putHeader("Content-Type", "application/json; odata.metadata=minimal; charset=utf-8")
                .putHeader("OData-Version", "4.0")
                .end(item.encode());
    }

    public void getListItem(RoutingContext ctx, GatewayPrincipal principal, DavNode node) {
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.NODE_VIEW_META, node.isCollection());
        sendODataJson(ctx, 200, GraphDriveItemMapper.toListItem(
                nl.ecm.gateway.core.port.DavRepository.normalizeNodeId(node.id()), node));
    }

    public void getListItemFields(RoutingContext ctx, GatewayPrincipal principal, DavNode node) {
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.NODE_VIEW_META, node.isCollection());
        sendODataJson(ctx, 200, GraphDriveItemMapper.extractFields(node));
    }

    public void patchListItemFields(
            RoutingContext ctx,
            GatewayPrincipal principal,
            DavNode node,
            JsonObject body
    ) {
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.BULK_METADATA_EDIT, node.isCollection());
        Set<String> lockTokens = extractLockTokens(ctx);
        lockManager.assertUnlockedOrTokenValid(node.path(), lockTokens);

        FilteringDavRepository repo = repositoryRegistry.active();
        applyFieldsUpdate(principal, repo, node.path(), body);
        DavNode refreshed = repo.find(principal, node.path()).orElse(node);
        sendODataJson(ctx, 200, GraphDriveItemMapper.extractFields(refreshed));
    }

    public void listVersions(RoutingContext ctx, GatewayPrincipal principal, ResolvedDrive drive, DavNode node) {
        if (node.isCollection()) {
            throw DavException.badRequest("Folders do not have document version histories");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.NODE_VIEW_META, false);

        FilteringDavRepository repo = repositoryRegistry.active();
        List<JsonObject> versions = new ArrayList<>();
        if (repo.supportsVersioning()) {
            for (DavVersion v : repo.listVersions(principal, node.path())) {
                versions.add(GraphDriveItemMapper.toDriveItemVersion(v));
            }
        }
        String baseUrl = resolveBaseUrl(ctx);
        sendODataJson(ctx, 200, GraphDriveItemMapper.collectionEnvelope(
                baseUrl + "/graph/v1.0/$metadata#drives('" + GraphDriveItemMapper.encodeSegment(drive.driveId())
                        + "')/items/versions",
                versions,
                versions.size(),
                queryOptions(ctx).count(),
                null,
                null
        ));
    }

    public void listPermissions(RoutingContext ctx, GatewayPrincipal principal, ResolvedDrive drive, DavNode node) {
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.NODE_VIEW_META, node.isCollection());
        JsonArray permArr = GraphDriveItemMapper.toPermissionsArray(perms);
        List<JsonObject> list = new ArrayList<>();
        for (int i = 0; i < permArr.size(); i++) {
            list.add(permArr.getJsonObject(i));
        }
        String baseUrl = resolveBaseUrl(ctx);
        sendODataJson(ctx, 200, GraphDriveItemMapper.collectionEnvelope(
                baseUrl + "/graph/v1.0/$metadata#drives('" + GraphDriveItemMapper.encodeSegment(drive.driveId())
                        + "')/items/permissions",
                list,
                list.size(),
                queryOptions(ctx).count(),
                null,
                null
        ));
    }

    public void checkoutItem(RoutingContext ctx, GatewayPrincipal principal, DavNode node) {
        if (node.isCollection()) {
            throw DavException.badRequest("Cannot checkout a folder");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.DOC_CHECKOUT_CHECKIN, false);

        Set<String> existingTokens = extractLockTokens(ctx);
        lockManager.assertUnlockedOrTokenValid(node.path(), existingTokens);

        FilteringDavRepository repo = repositoryRegistry.active();
        if (repo.supportsVersioning()) {
            repo.checkout(principal, node.path());
        }
        DavLock lock = lockManager.acquire(node.path(), "exclusive", "0", principal.userId(), 1800L, principal.userId());
        ctx.response()
                .setStatusCode(204)
                .putHeader("X-Lock-Token", lock.token())
                .end();
    }

    public void checkinItem(RoutingContext ctx, GatewayPrincipal principal, DavNode node, JsonObject body) {
        if (node.isCollection()) {
            throw DavException.badRequest("Cannot checkin a folder");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.DOC_CHECKOUT_CHECKIN, false);

        String checkInAs = body == null ? "published" : body.getString("checkInAs", "published");
        boolean asMajor = !"draft".equalsIgnoreCase(checkInAs) && !"minor".equalsIgnoreCase(checkInAs);

        FilteringDavRepository repo = repositoryRegistry.active();
        if (repo.supportsVersioning()) {
            repo.checkin(principal, node.path(), asMajor);
        }
        for (DavLock lock : lockManager.activeLocksFor(node.path())) {
            if (principal.userId().equalsIgnoreCase(lock.owner())) {
                lockManager.unlock(node.path(), lock.token());
            }
        }
        ctx.response().setStatusCode(204).end();
    }

    public void searchItems(
            RoutingContext ctx,
            GatewayPrincipal principal,
            ResolvedDrive drive,
            DavPath scopePath,
            String rawQuery
    ) {
        executeSearch(ctx, principal, drive, scopePath, rawQuery, queryOptions(ctx));
    }

    public void deltaItems(RoutingContext ctx, GatewayPrincipal principal, ResolvedDrive drive, DavPath scopePath) {
        EffectivePermissions rootPerms = permissionEvaluator.evaluate(principal, scopePath);
        enforceRbac(rootPerms, EcmCapability.NODE_VIEW_META, true);

        ODataQueryOptions opts = queryOptions(ctx);
        Instant since = decodeDeltaToken(ctx.request().getParam("token"));
        FilteringDavRepository repo = repositoryRegistry.active();
        List<DavNode> modified = repo.listModifiedSince(principal, scopePath, since, 1_000);

        List<DavNode> visible = new ArrayList<>();
        Instant latestSeen = since == null ? Instant.EPOCH : since;
        for (DavNode n : modified) {
            EffectivePermissions p = permissionEvaluator.evaluate(principal, n.path());
            if (!isAllowed(p, EcmCapability.NODE_VIEW_META, n.isCollection())) {
                continue;
            }
            visible.add(n);
            if (n.lastModifiedAt() != null && n.lastModifiedAt().isAfter(latestSeen)) {
                latestSeen = n.lastModifiedAt();
            }
        }

        List<DavNode> filtered = opts.filterAndSort(visible);
        List<DavNode> page = opts.paginate(filtered);
        String baseUrl = resolveBaseUrl(ctx);
        List<JsonObject> items = new ArrayList<>(page.size());
        for (DavNode n : page) {
            items.add(buildDriveItem(baseUrl, drive, n, opts, principal, repo,
                    permissionEvaluator.evaluate(principal, n.path())));
        }

        String nextLink = buildNextLink(ctx, baseUrl, opts, filtered.size());
        String deltaLink = null;
        if (nextLink == null) {
            Instant nextSince = latestSeen.equals(Instant.EPOCH) ? Instant.now() : latestSeen.plusMillis(1);
            String token = Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(nextSince.toString().getBytes(StandardCharsets.UTF_8));
            DavPath rel = GraphDriveItemMapper.relativize(drive.rootPath(), scopePath);
            String deltaBase = rel.isRoot()
                    ? baseUrl + "/graph/v1.0/drives/" + GraphDriveItemMapper.encodeSegment(drive.driveId()) + "/root/delta"
                    : baseUrl + "/graph/v1.0/drives/" + GraphDriveItemMapper.encodeSegment(drive.driveId())
                            + "/root:" + rel.value() + ":/delta";
            deltaLink = deltaBase + "?token=" + token;
        }

        sendODataJson(ctx, 200, GraphDriveItemMapper.collectionEnvelope(
                baseUrl + "/graph/v1.0/$metadata#Collection(driveItem)",
                items,
                filtered.size(),
                opts.count(),
                nextLink,
                deltaLink
        ));
    }

    public void createUploadSession(
            RoutingContext ctx,
            GatewayPrincipal principal,
            ResolvedDrive drive,
            DavPath targetPath,
            JsonObject body
    ) {
        if (targetPath.isRoot() || targetPath.equals(drive.rootPath())) {
            throw DavException.badRequest("Upload session requires a target file path");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, targetPath);
        enforceRbac(perms, EcmCapability.DOC_CHECKOUT_CHECKIN, false);

        JsonObject itemCfg = body != null ? body.getJsonObject("item") : null;
        String conflictBehavior = itemCfg != null
                ? itemCfg.getString("@microsoft.graph.conflictBehavior", "replace")
                : "replace";
        String contentType = itemCfg != null ? itemCfg.getString("mimeType") : null;

        GraphUploadSessionStore.UploadSession session = uploadSessions.create(
                drive.driveId(), targetPath, principal.userId(), contentType, conflictBehavior
        );
        String baseUrl = resolveBaseUrl(ctx);
        sendODataJson(ctx, 200, new JsonObject()
                .put("uploadUrl", baseUrl + "/graph/v1.0/uploadSessions/" + session.sessionId())
                .put("expirationDateTime", session.expiresAt().toString())
                .put("nextExpectedRanges", new JsonArray().add("0-")));
    }

    public void getUploadSessionStatus(RoutingContext ctx, GatewayPrincipal principal, String sessionId) {
        GraphUploadSessionStore.UploadSession session = uploadSessions.find(sessionId)
                .orElseThrow(() -> DavException.notFound("Upload session not found or expired: " + sessionId));
        if (!session.ownerUserId().equalsIgnoreCase(principal.userId())) {
            throw DavException.forbidden("Upload session belongs to a different user");
        }
        sendODataJson(ctx, 200, new JsonObject()
                .put("expirationDateTime", session.expiresAt().toString())
                .put("nextExpectedRanges", new JsonArray().add(session.bytesWritten() + "-")));
    }

    public void uploadSessionChunk(
            RoutingContext ctx,
            GatewayPrincipal principal,
            String sessionId,
            Path chunkFile
    ) throws Exception {
        GraphUploadSessionStore.UploadSession session = uploadSessions.find(sessionId)
                .orElseThrow(() -> DavException.notFound("Upload session not found or expired: " + sessionId));
        if (!session.ownerUserId().equalsIgnoreCase(principal.userId())) {
            throw DavException.forbidden("Upload session belongs to a different user");
        }
        String rangeHeader = ctx.request().getHeader("Content-Range");
        if (rangeHeader == null || rangeHeader.isBlank()) {
            throw DavException.badRequest("Missing Content-Range header (expected 'bytes start-end/total')");
        }
        Matcher m = CONTENT_RANGE_PATTERN.matcher(rangeHeader.trim());
        if (!m.matches()) {
            throw DavException.badRequest("Invalid Content-Range header: " + rangeHeader);
        }
        long start = Long.parseLong(m.group(1));
        long end = Long.parseLong(m.group(2));
        long total = Long.parseLong(m.group(3));

        long maxBytes = Math.max(1024L, config.odata().maxUploadSessionBytes());
        GraphUploadSessionStore.ChunkResult res = uploadSessions.appendChunk(
                session, start, end, total, chunkFile, maxBytes
        );
        if (!res.completed()) {
            sendODataJson(ctx, 202, new JsonObject()
                    .put("expirationDateTime", session.expiresAt().toString())
                    .put("nextExpectedRanges", new JsonArray().add(res.nextExpectedByte() + "-")));
            return;
        }

        FilteringDavRepository repo = repositoryRegistry.active();
        ResolvedDrive drive = resolveDrive(session.driveId(), repo);
        DavPath finalPath = resolveTargetWithConflictBehavior(
                principal, repo, session.targetPath().parent(), session.targetPath().name(), session.conflictBehavior()
        );
        enforceMaxFileSize(repo, principal, finalPath.parent(), res.totalBytes());
        lockManager.assertUnlockedOrTokenValid(finalPath, extractLockTokens(ctx));

        boolean existed = repo.find(principal, finalPath).isPresent();
        DavDocument saved;
        try (InputStream in = uploadSessions.openAssembledContent(session)) {
            saved = repo.putDocument(principal, finalPath, in, res.totalBytes(), session.contentType(), null);
        } finally {
            uploadSessions.complete(sessionId);
        }
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject item = buildDriveItem(baseUrl, drive, saved, queryOptions(ctx), principal, repo,
                permissionEvaluator.evaluate(principal, saved.path()));
        sendODataJson(ctx, existed ? 200 : 201, item);
    }

    public void cancelUploadSession(RoutingContext ctx, GatewayPrincipal principal, String sessionId) {
        uploadSessions.find(sessionId).ifPresent(s -> {
            if (!s.ownerUserId().equalsIgnoreCase(principal.userId())) {
                throw DavException.forbidden("Upload session belongs to a different user");
            }
            uploadSessions.cancel(sessionId);
        });
        ctx.response().setStatusCode(204).end();
    }

    public ResolvedDrive resolveDrive(String driveId, FilteringDavRepository repo) {
        String id = driveId == null ? "" : driveId.trim();
        if (id.isEmpty()
                || id.equalsIgnoreCase(config.odata().defaultDriveId())
                || id.equalsIgnoreCase(repo.backendName())) {
            return new ResolvedDrive(config.odata().defaultDriveId(), config.odata().defaultDriveName(), DavPath.ROOT);
        }
        for (DepartmentScope scope : stateRegistry.active().listDepartmentScopes()) {
            if (scope.scopeId().equalsIgnoreCase(id)) {
                return new ResolvedDrive(scope.scopeId(), scope.label(), DavPath.of(scope.rootPath()));
            }
        }
        throw DavException.notFound("Drive not found: " + driveId);
    }

    public DavNode resolveItemByIdOrThrow(
            GatewayPrincipal principal,
            FilteringDavRepository repo,
            ResolvedDrive drive,
            String itemId
    ) {
        if ("root".equalsIgnoreCase(itemId)) {
            return repo.find(principal, drive.rootPath())
                    .orElseThrow(() -> DavException.notFound("Drive root not found: " + drive.rootPath()));
        }
        DavNode found = repo.findById(principal, itemId)
                .orElseThrow(() -> DavException.notFound("Item not found: " + itemId));
        if (!drive.rootPath().isRoot()
                && !found.path().equals(drive.rootPath())
                && !drive.rootPath().isAncestorOf(found.path())) {
            throw DavException.notFound("Item does not belong to drive '" + drive.driveId() + "'");
        }
        return found;
    }

    public DavPath resolveDriveRelativePath(ResolvedDrive drive, String rawRelative) {
        String decoded = URLDecoder.decode(rawRelative == null ? "" : rawRelative, StandardCharsets.UTF_8).trim();
        while (decoded.startsWith("/")) {
            decoded = decoded.substring(1);
        }
        while (decoded.endsWith("/")) {
            decoded = decoded.substring(0, decoded.length() - 1);
        }
        if (decoded.isEmpty()) {
            return drive.rootPath();
        }
        DavPath relative = DavPath.of("/" + decoded);
        if (drive.rootPath().isRoot()) {
            return relative;
        }
        return DavPath.of(drive.rootPath().value() + relative.value());
    }

    public static Optional<String> parseSearchFunctionQuery(String segment) {
        if (segment == null) {
            return Optional.empty();
        }
        Matcher m = SEARCH_FN_PATTERN.matcher(segment.trim());
        return m.matches() ? Optional.of(m.group(1)) : Optional.empty();
    }

    private void executeSearch(
            RoutingContext ctx,
            GatewayPrincipal principal,
            ResolvedDrive drive,
            DavPath scopePath,
            String rawQuery,
            ODataQueryOptions opts
    ) {
        SearchResult res = searchService.search(principal, scopePath, rawQuery, null, Math.min(200, opts.top() + opts.skip()));
        FilteringDavRepository repo = repositoryRegistry.active();
        String baseUrl = resolveBaseUrl(ctx);
        List<DavNode> nodes = new ArrayList<>();
        for (SearchHit hit : res.hits()) {
            DavPath hitPath = DavPath.of(hit.path());
            repo.find(principal, hitPath).ifPresent(nodes::add);
        }
        List<DavNode> filtered = opts.filterAndSort(nodes);
        List<DavNode> page = opts.paginate(filtered);
        List<JsonObject> items = new ArrayList<>(page.size());
        for (DavNode n : page) {
            items.add(buildDriveItem(baseUrl, drive, n, opts, principal, repo,
                    permissionEvaluator.evaluate(principal, n.path())));
        }
        sendODataJson(ctx, 200, GraphDriveItemMapper.collectionEnvelope(
                baseUrl + "/graph/v1.0/$metadata#Collection(driveItem)",
                items,
                filtered.size(),
                opts.count(),
                buildNextLink(ctx, baseUrl, opts, filtered.size()),
                null
        ));
    }

    private JsonObject buildDriveItem(
            String baseUrl,
            ResolvedDrive drive,
            DavNode node,
            ODataQueryOptions opts,
            GatewayPrincipal principal,
            FilteringDavRepository repo,
            EffectivePermissions perms
    ) {
        Integer childCount = null;
        List<JsonObject> expandedChildren = null;
        if (node.isCollection() && opts != null && opts.hasExpand("children")) {
            List<DavNode> kids = repo.listChildren(principal, node.path());
            childCount = kids.size();
            expandedChildren = new ArrayList<>();
            for (DavNode k : kids) {
                expandedChildren.add(GraphDriveItemMapper.toDriveItem(
                        baseUrl, drive.driveId(), drive.rootPath(), k, null, null, null, null, null));
            }
        }
        List<DavVersion> expandedVersions = (!node.isCollection() && opts != null && opts.hasExpand("versions")
                && repo.supportsVersioning())
                ? repo.listVersions(principal, node.path())
                : null;
        EffectivePermissions expandedPerms = (opts != null && opts.hasExpand("permissions")) ? perms : null;

        return GraphDriveItemMapper.toDriveItem(
                baseUrl,
                drive.driveId(),
                drive.rootPath(),
                node,
                childCount,
                opts,
                expandedVersions,
                expandedPerms,
                expandedChildren
        );
    }

    private void applyFieldsUpdate(
            GatewayPrincipal principal,
            FilteringDavRepository repo,
            DavPath path,
            JsonObject fields
    ) {
        if (fields == null || fields.isEmpty()) {
            return;
        }
        List<DavPropertyUpdate> updates = new ArrayList<>();
        for (Map.Entry<String, Object> entry : fields) {
            String key = entry.getKey();
            if (key == null || key.isBlank() || key.startsWith("@odata.") || "id".equalsIgnoreCase(key)) {
                continue;
            }
            DavPropertyName propName = new DavPropertyName(FILENET_NS, key.trim());
            if (entry.getValue() == null) {
                updates.add(DavPropertyUpdate.remove(propName));
            } else {
                updates.add(DavPropertyUpdate.set(propName, String.valueOf(entry.getValue())));
            }
        }
        if (!updates.isEmpty()) {
            repo.updateProperties(principal, path, updates);
        }
    }

    private DavPath resolveTargetWithConflictBehavior(
            GatewayPrincipal principal,
            FilteringDavRepository repo,
            DavPath parentPath,
            String name,
            String conflictBehavior
    ) {
        DavPath candidate = parentPath.resolve(name);
        if (repo.find(principal, candidate).isEmpty()) {
            return candidate;
        }
        String mode = conflictBehavior == null ? "fail" : conflictBehavior.trim().toLowerCase(Locale.ROOT);
        if ("replace".equals(mode)) {
            return candidate;
        }
        if ("rename".equals(mode)) {
            int dot = name.lastIndexOf('.');
            String base = dot > 0 ? name.substring(0, dot) : name;
            String ext = dot > 0 ? name.substring(dot) : "";
            for (int i = 1; i <= 100; i++) {
                DavPath alt = parentPath.resolve(base + " " + i + ext);
                if (repo.find(principal, alt).isEmpty()) {
                    return alt;
                }
            }
        }
        throw DavException.conflict("An item with the specified name already exists: " + name);
    }

    private DavPath resolveParentRefPath(ResolvedDrive drive, String rawParentPath) {
        String p = rawParentPath.trim();
        int idx = p.indexOf("root:");
        String rel = idx >= 0 ? p.substring(idx + "root:".length()) : p;
        return resolveDriveRelativePath(drive, rel);
    }

    private void verifyIfMatch(RoutingContext ctx, DavNode node) {
        String ifMatch = ctx.request().getHeader("If-Match");
        if (ifMatch == null || ifMatch.isBlank() || "*".equals(ifMatch.trim())) {
            return;
        }
        String current = node.etag() == null ? "" : node.etag().trim();
        if (!current.equals(ifMatch.trim())) {
            throw DavException.preconditionFailed("ETag mismatch: resource was modified concurrently", null);
        }
    }

    private void enforceMaxFileSize(
            FilteringDavRepository repo,
            GatewayPrincipal principal,
            DavPath parentFolder,
            long length
    ) {
        dispatcher.enforceMaxFileSize(repo, principal, parentFolder, length);
    }

    private Set<String> extractLockTokens(RoutingContext ctx) {
        Set<String> tokens = new LinkedHashSet<>();
        String xLock = ctx.request().getHeader("X-Lock-Token");
        if (xLock != null && !xLock.isBlank()) {
            tokens.add(stripAngleBrackets(xLock.trim()));
        }
        String lockToken = ctx.request().getHeader("Lock-Token");
        if (lockToken != null && !lockToken.isBlank()) {
            tokens.add(stripAngleBrackets(lockToken.trim()));
        }
        return tokens;
    }

    private static String stripAngleBrackets(String s) {
        if (s.startsWith("<") && s.endsWith(">") && s.length() > 2) {
            return s.substring(1, s.length() - 1).trim();
        }
        return s;
    }

    private ODataQueryOptions queryOptions(RoutingContext ctx) {
        int maxPage = config.odata() != null ? config.odata().maxPageSize() : 200;
        return ODataQueryOptions.fromRoutingContext(ctx, Math.min(100, maxPage), maxPage);
    }

    private static String buildNextLink(RoutingContext ctx, String baseUrl, ODataQueryOptions opts, int totalSize) {
        int nextSkip = opts.skip() + opts.top();
        if (nextSkip >= totalSize) {
            return null;
        }
        StringBuilder url = new StringBuilder(baseUrl).append(ctx.request().path())
                .append("?$top=").append(opts.top())
                .append("&$skiptoken=").append(nextSkip);
        if (opts.filter() != null && !opts.filter().isBlank()) {
            url.append("&$filter=").append(GraphDriveItemMapper.encodeSegment(opts.filter()));
        }
        if (opts.count()) {
            url.append("&$count=true");
        }
        return url.toString();
    }

    private static Instant decodeDeltaToken(String rawToken) {
        if (rawToken == null || rawToken.isBlank() || "latest".equalsIgnoreCase(rawToken.trim())) {
            return "latest".equalsIgnoreCase(rawToken == null ? "" : rawToken.trim()) ? Instant.now() : null;
        }
        try {
            String decoded = new String(Base64.getUrlDecoder().decode(rawToken.trim()), StandardCharsets.UTF_8);
            return Instant.parse(decoded);
        } catch (IllegalArgumentException | DateTimeParseException e) {
            throw DavException.badRequest("Invalid delta token");
        }
    }

    private boolean isAllowed(EffectivePermissions perms, EcmCapability cap, boolean isCollection) {
        return dispatcher.isAllowed(perms, cap, isCollection);
    }

    private void enforceRbac(EffectivePermissions perms, EcmCapability cap, boolean isCollection) {
        dispatcher.enforceRbac(perms, cap, isCollection);
    }

    public String resolveBaseUrl(RoutingContext ctx) {
        return dispatcher.resolveBaseUrl(ctx);
    }

    public static void sendODataJson(RoutingContext ctx, int status, JsonObject payload) {
        if (ctx.response().ended()) {
            return;
        }
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "application/json; odata.metadata=minimal; charset=utf-8")
                .putHeader("OData-Version", "4.0")
                .end(payload.encode());
    }
}
