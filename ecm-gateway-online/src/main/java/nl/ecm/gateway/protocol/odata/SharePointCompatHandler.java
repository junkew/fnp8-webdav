package nl.ecm.gateway.protocol.odata;

import java.io.InputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.DepartmentScope;

/**
 * SharePoint 2013/2016 On-Premise &amp; SharePoint Online legacy REST compatibility facade
 * ({@code /_api/web/...} and {@code /sites/{site}/_api/web/...}).
 *
 * <p>Supports both SharePoint 2013/2016 OData v3 Verbose JSON ({@code Accept: application/json;odata=verbose}
 * yielding {@code {"d": ...}} / {@code {"d": {"results": [...]}}}) and SharePoint 2016+/Online OData v4 JSON
 * ({@code {"value": [...]}}), as well as {@code X-HTTP-Method} tunneling ({@code MERGE}, {@code DELETE}, {@code PUT})
 * and {@code POST /_api/contextinfo} digest bootstrapping. All operations execute against the exact same
 * {@link FilteringDavRepository}, RBAC, DLP policies, and {@link LockManager} as WebDAV and Graph.
 */
@ApplicationScoped
public class SharePointCompatHandler {

    private static final String FILENET_NS = "urn:filenet:p8:props";

    private final GatewayConfig config;
    private final RepositoryRegistry repositoryRegistry;
    private final AppStateStoreRegistry stateRegistry;
    private final EffectivePermissionEvaluator permissionEvaluator;
    private final LockManager lockManager;
    private final ODataRequestDispatcher dispatcher;

    @Inject
    public SharePointCompatHandler(
            GatewayConfig config,
            RepositoryRegistry repositoryRegistry,
            AppStateStoreRegistry stateRegistry,
            EffectivePermissionEvaluator permissionEvaluator,
            LockManager lockManager,
            ODataRequestDispatcher dispatcher
    ) {
        this.config = config;
        this.repositoryRegistry = repositoryRegistry;
        this.stateRegistry = stateRegistry;
        this.permissionEvaluator = permissionEvaluator;
        this.lockManager = lockManager;
        this.dispatcher = dispatcher;
    }

    public void contextInfo(RoutingContext ctx, String sitePrefix) {
        String baseUrl = resolveBaseUrl(ctx);
        String webFullUrl = baseUrl + (sitePrefix.isEmpty() ? "" : sitePrefix);
        JsonObject info = new JsonObject()
                .put("FormDigestTimeoutSeconds", 1800)
                .put("FormDigestValue", "0x" + UUID.randomUUID().toString().replace("-", "").toUpperCase(Locale.ROOT)
                        + "," + Instant.now())
                .put("LibraryVersion", "16.0.25000.12000")
                .put("SiteFullUrl", webFullUrl)
                .put("WebFullUrl", webFullUrl);
        if (isVerboseOData(ctx)) {
            sendSpJson(ctx, 200, new JsonObject().put("d", new JsonObject().put("GetContextWebInformation", info)));
        } else {
            sendSpJson(ctx, 200, info);
        }
    }

    public void getWebInfo(RoutingContext ctx, String sitePrefix) {
        String baseUrl = resolveBaseUrl(ctx);
        String rel = sitePrefix.isEmpty() ? "/" : sitePrefix;
        JsonObject web = new JsonObject()
                .put("Title", config.odata().defaultDriveName())
                .put("ServerRelativeUrl", rel)
                .put("Url", baseUrl + (sitePrefix.isEmpty() ? "" : sitePrefix))
                .put("Backend", repositoryRegistry.active().backendName());
        sendEntity(ctx, 200, baseUrl, "SP.Web", web, sitePrefix + "/_api/web");
    }

    public record ResolvedList(String id, String title, DavPath rootPath) {
    }

    public ResolvedList resolveListByTitle(String rawTitle, FilteringDavRepository repo, GatewayPrincipal principal) {
        String title = rawTitle == null ? "" : rawTitle.trim();
        String defaultTitle = config.odata().defaultDriveName();
        if (title.equalsIgnoreCase(defaultTitle)
                || "Documents".equalsIgnoreCase(title)
                || "Documenten".equalsIgnoreCase(title)
                || "Shared Documents".equalsIgnoreCase(title)
                || "Gedeelde documenten".equalsIgnoreCase(title)) {
            return new ResolvedList(config.odata().defaultDriveId(), defaultTitle, DavPath.ROOT);
        }
        for (DepartmentScope scope : stateRegistry.active().listDepartmentScopes()) {
            if (scope.label().equalsIgnoreCase(title) || scope.scopeId().equalsIgnoreCase(title)) {
                DavPath root = DavPath.of(scope.rootPath());
                if (repo.find(principal, root).isPresent()) {
                    return new ResolvedList(scope.scopeId(), scope.label(), root);
                }
            }
        }
        throw DavException.notFound("SharePoint list/document library not found: " + rawTitle);
    }

    public void listDocumentLibraries(RoutingContext ctx, GatewayPrincipal principal, String sitePrefix) {
        FilteringDavRepository repo = repositoryRegistry.active();
        String baseUrl = resolveBaseUrl(ctx);
        List<JsonObject> out = new ArrayList<>();
        out.add(toSpList(baseUrl, sitePrefix, config.odata().defaultDriveId(), config.odata().defaultDriveName(), DavPath.ROOT));
        for (DepartmentScope scope : stateRegistry.active().listDepartmentScopes()) {
            DavPath sp = DavPath.of(scope.rootPath());
            if (!sp.isRoot() && repo.find(principal, sp).isPresent()) {
                out.add(toSpList(baseUrl, sitePrefix, scope.scopeId(), scope.label(), sp));
            }
        }
        sendCollection(ctx, 200, out);
    }

    public void getDocumentLibrary(RoutingContext ctx, GatewayPrincipal principal, String title, String sitePrefix) {
        FilteringDavRepository repo = repositoryRegistry.active();
        ResolvedList list = resolveListByTitle(title, repo, principal);
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject spList = toSpList(baseUrl, sitePrefix, list.id(), list.title(), list.rootPath());
        sendEntity(ctx, 200, baseUrl, "SP.List", spList,
                sitePrefix + "/_api/web/Lists/GetByTitle('" + list.title() + "')");
    }

    public void listLibraryItems(RoutingContext ctx, GatewayPrincipal principal, String title, String sitePrefix) {
        FilteringDavRepository repo = repositoryRegistry.active();
        ResolvedList list = resolveListByTitle(title, repo, principal);
        enforceRbac(permissionEvaluator.evaluate(principal, list.rootPath()), EcmCapability.NODE_VIEW_META, true);

        ODataQueryOptions opts = ODataQueryOptions.fromRoutingContext(ctx, 100, config.odata().maxPageSize());
        List<DavNode> all = repo.listModifiedSince(principal, list.rootPath(), null, 2_000);
        List<DavNode> visible = new ArrayList<>();
        for (DavNode n : all) {
            if (n.path().equals(list.rootPath())) {
                continue;
            }
            if (isAllowed(permissionEvaluator.evaluate(principal, n.path()), EcmCapability.NODE_VIEW_META, n.isCollection())) {
                visible.add(n);
            }
        }
        List<DavNode> filtered = opts.paginate(opts.filterAndSort(visible));
        String baseUrl = resolveBaseUrl(ctx);
        List<JsonObject> out = new ArrayList<>(filtered.size());
        for (DavNode n : filtered) {
            out.add(GraphDriveItemMapper.applySelect(toSpListItem(baseUrl, sitePrefix, list, n, opts), opts));
        }
        sendCollection(ctx, 200, out);
    }

    public void getLibraryItemById(
            RoutingContext ctx,
            GatewayPrincipal principal,
            String title,
            String itemId,
            String sitePrefix
    ) {
        FilteringDavRepository repo = repositoryRegistry.active();
        ResolvedList list = resolveListByTitle(title, repo, principal);
        DavNode node = repo.findById(principal, itemId)
                .orElseThrow(() -> DavException.notFound("List item not found: " + itemId));
        if (!list.rootPath().isRoot() && !list.rootPath().isAncestorOf(node.path())) {
            throw DavException.notFound("List item not in library '" + list.title() + "': " + itemId);
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_VIEW_META, node.isCollection());
        ODataQueryOptions opts = ODataQueryOptions.fromRoutingContext(ctx, 100, config.odata().maxPageSize());
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject item = GraphDriveItemMapper.applySelect(toSpListItem(baseUrl, sitePrefix, list, node, opts), opts);
        sendEntity(ctx, 200, baseUrl, "SP.ListItem", item,
                sitePrefix + "/_api/web/Lists/GetByTitle('" + list.title() + "')/Items('"
                        + DavRepository.normalizeNodeId(node.id()) + "')");
    }

    private JsonObject toSpList(String baseUrl, String sitePrefix, String id, String title, DavPath rootPath) {
        return new JsonObject()
                .put("Id", id)
                .put("Title", title)
                .put("BaseTemplate", 101) // SharePoint Document Library
                .put("BaseType", 1)
                .put("RootFolder", new JsonObject().put("ServerRelativeUrl", rootPath.value()))
                .put("Items", new JsonObject().put("__deferred", new JsonObject()
                        .put("uri", baseUrl + sitePrefix + "/_api/web/Lists/GetByTitle('" + title + "')/Items")));
    }

    private JsonObject toSpListItem(
            String baseUrl,
            String sitePrefix,
            ResolvedList list,
            DavNode node,
            ODataQueryOptions opts
    ) {
        String uid = DavRepository.normalizeNodeId(node.id());
        JsonObject item = GraphDriveItemMapper.extractFields(node);
        item.put("Id", uid)
                .put("ID", uid)
                .put("UniqueId", uid)
                .put("FSObjType", node.isCollection() ? 1 : 0)
                .put("Created", formatInstant(node.createdAt()))
                .put("Modified", formatInstant(node.lastModifiedAt()))
                .put("ParentListTitle", list.title());
        if (opts != null && opts.hasExpand("file") && node instanceof DavDocument doc) {
            item.put("File", toSpFile(baseUrl, sitePrefix, doc));
        }
        if (opts != null && opts.hasExpand("folder") && node.isCollection()) {
            item.put("Folder", toSpFolder(baseUrl, sitePrefix, node));
        }
        return item;
    }

    public void listFolders(RoutingContext ctx, GatewayPrincipal principal, DavPath folderPath, String sitePrefix) {
        FilteringDavRepository repo = repositoryRegistry.active();
        EffectivePermissions parentPerms = permissionEvaluator.evaluate(principal, folderPath);
        enforceRbac(parentPerms, EcmCapability.NODE_VIEW_META, true);

        ODataQueryOptions opts = ODataQueryOptions.fromRoutingContext(ctx, 100, config.odata().maxPageSize());
        List<DavNode> folders = new ArrayList<>();
        for (DavNode child : repo.queryChildren(principal, folderPath,
                ODataFilterEvaluator.extractPushdownHint(opts.filter(), true, false, 5_000))) {
            if (!child.isCollection()) {
                continue;
            }
            if (isAllowed(permissionEvaluator.evaluate(principal, child.path()), EcmCapability.NODE_VIEW_META, true)) {
                folders.add(child);
            }
        }
        List<DavNode> filtered = opts.paginate(opts.filterAndSort(folders));
        String baseUrl = resolveBaseUrl(ctx);
        List<JsonObject> out = new ArrayList<>(filtered.size());
        for (DavNode f : filtered) {
            out.add(GraphDriveItemMapper.applySelect(toSpFolder(baseUrl, sitePrefix, f), opts));
        }
        sendCollection(ctx, 200, out);
    }

    public void listFiles(RoutingContext ctx, GatewayPrincipal principal, DavPath folderPath, String sitePrefix) {
        FilteringDavRepository repo = repositoryRegistry.active();
        EffectivePermissions parentPerms = permissionEvaluator.evaluate(principal, folderPath);
        enforceRbac(parentPerms, EcmCapability.NODE_VIEW_META, true);

        ODataQueryOptions opts = ODataQueryOptions.fromRoutingContext(ctx, 100, config.odata().maxPageSize());
        List<DavNode> files = new ArrayList<>();
        for (DavNode child : repo.queryChildren(principal, folderPath,
                ODataFilterEvaluator.extractPushdownHint(opts.filter(), false, true, 5_000))) {
            if (child.isCollection()) {
                continue;
            }
            if (isAllowed(permissionEvaluator.evaluate(principal, child.path()), EcmCapability.NODE_VIEW_META, false)) {
                files.add(child);
            }
        }
        List<DavNode> filtered = opts.paginate(opts.filterAndSort(files));
        String baseUrl = resolveBaseUrl(ctx);
        List<JsonObject> out = new ArrayList<>(filtered.size());
        for (DavNode d : filtered) {
            out.add(GraphDriveItemMapper.applySelect(toSpFile(baseUrl, sitePrefix, (DavDocument) d), opts));
        }
        sendCollection(ctx, 200, out);
    }

    public void getFolder(RoutingContext ctx, GatewayPrincipal principal, DavNode node, String sitePrefix) {
        if (!node.isCollection()) {
            throw DavException.notFound("Folder not found: " + node.path());
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_VIEW_META, true);
        ODataQueryOptions opts = ODataQueryOptions.fromRoutingContext(ctx, 100, config.odata().maxPageSize());
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject sp = GraphDriveItemMapper.applySelect(toSpFolder(baseUrl, sitePrefix, node), opts);
        sendEntity(ctx, 200, baseUrl, "SP.Folder", sp,
                sitePrefix + "/_api/web/GetFolderByServerRelativeUrl('" + node.path().value() + "')");
    }

    public void createFolder(
            RoutingContext ctx,
            GatewayPrincipal principal,
            DavPath targetPath,
            String sitePrefix
    ) {
        if (targetPath.isRoot()) {
            throw DavException.badRequest("Cannot create root folder");
        }
        enforceRbac(permissionEvaluator.evaluate(principal, targetPath.parent()), EcmCapability.NODE_MOVE_COPY, true);
        lockManager.assertUnlockedOrTokenValid(targetPath.parent(), Set.of());

        DavCollection created = repositoryRegistry.active().createCollection(principal, targetPath);
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject sp = toSpFolder(baseUrl, sitePrefix, created);
        sendEntity(ctx, 201, baseUrl, "SP.Folder", sp,
                sitePrefix + "/_api/web/GetFolderByServerRelativeUrl('" + created.path().value() + "')");
    }

    public void getFile(RoutingContext ctx, GatewayPrincipal principal, DavNode node, String sitePrefix) {
        if (node.isCollection() || !(node instanceof DavDocument doc)) {
            throw DavException.notFound("File not found: " + node.path());
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_VIEW_META, false);
        ODataQueryOptions opts = ODataQueryOptions.fromRoutingContext(ctx, 100, config.odata().maxPageSize());
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject sp = GraphDriveItemMapper.applySelect(toSpFile(baseUrl, sitePrefix, doc), opts);
        sendEntity(ctx, 200, baseUrl, "SP.File", sp,
                sitePrefix + "/_api/web/GetFileByServerRelativeUrl('" + doc.path().value() + "')");
    }

    public void uploadFile(
            RoutingContext ctx,
            GatewayPrincipal principal,
            DavPath targetPath,
            boolean overwrite,
            Path tempFile,
            String sitePrefix
    ) throws Exception {
        if (targetPath.isRoot()) {
            throw DavException.badRequest("Cannot upload file to root");
        }
        enforceRbac(permissionEvaluator.evaluate(principal, targetPath), EcmCapability.DOC_CHECKOUT_CHECKIN, false);

        FilteringDavRepository repo = repositoryRegistry.active();
        Optional<DavNode> existing = repo.find(principal, targetPath);
        if (existing.isPresent() && !overwrite) {
            throw DavException.conflict("File already exists and overwrite=false: " + targetPath);
        }
        lockManager.assertUnlockedOrTokenValid(targetPath, Set.of());
        lockManager.assertUnlockedOrTokenValid(targetPath.parent(), Set.of());

        long length = Files.size(tempFile);
        dispatcher.enforceMaxFileSize(repo, principal, targetPath.parent(), length);

        String contentType = ctx.request().getHeader("Content-Type");
        DavDocument saved;
        try (InputStream in = Files.newInputStream(tempFile)) {
            saved = repo.putDocument(principal, targetPath, in, length, contentType, null);
        }
        String baseUrl = resolveBaseUrl(ctx);
        JsonObject sp = toSpFile(baseUrl, sitePrefix, saved);
        sendEntity(ctx, 200, baseUrl, "SP.File", sp,
                sitePrefix + "/_api/web/GetFileByServerRelativeUrl('" + saved.path().value() + "')");
    }

    public void downloadFileValue(RoutingContext ctx, GatewayPrincipal principal, DavNode node) throws Exception {
        dispatcher.streamProtectedDownload(ctx, principal, repositoryRegistry.active(), node, "SHAREPOINT_COMPAT");
    }

    public void deleteNode(RoutingContext ctx, GatewayPrincipal principal, DavNode node) {
        if (node.path().isRoot()) {
            throw DavException.forbidden("Cannot delete root folder");
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_TRASH_RESTORE, node.isCollection());
        lockManager.assertSubtreeUnlockedOrTokenValid(node.path(), Set.of());
        lockManager.assertUnlockedOrTokenValid(node.path().parent(), Set.of());
        repositoryRegistry.active().delete(principal, node.path());
        ctx.response().setStatusCode(200).end();
    }

    public void getListItemAllFields(RoutingContext ctx, GatewayPrincipal principal, DavNode node, String sitePrefix) {
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_VIEW_META, node.isCollection());
        JsonObject fields = GraphDriveItemMapper.extractFields(node);
        fields.put("Id", DavRepository.normalizeNodeId(node.id()));
        String baseUrl = resolveBaseUrl(ctx);
        sendEntity(ctx, 200, baseUrl, "SP.ListItem", fields,
                sitePrefix + "/_api/web/GetFileByServerRelativeUrl('" + node.path().value() + "')/ListItemAllFields");
    }

    public void updateListItemAllFields(
            RoutingContext ctx,
            GatewayPrincipal principal,
            DavNode node,
            JsonObject body
    ) {
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.BULK_METADATA_EDIT, node.isCollection());
        lockManager.assertUnlockedOrTokenValid(node.path(), Set.of());

        List<DavPropertyUpdate> updates = new ArrayList<>();
        for (Map.Entry<String, Object> e : body) {
            String key = e.getKey();
            if (key == null || key.isBlank() || "__metadata".equals(key) || key.startsWith("@odata.")) {
                continue;
            }
            DavPropertyName name = new DavPropertyName(FILENET_NS, key.trim());
            if (e.getValue() == null) {
                updates.add(DavPropertyUpdate.remove(name));
            } else {
                updates.add(DavPropertyUpdate.set(name, String.valueOf(e.getValue())));
            }
        }
        if (!updates.isEmpty()) {
            repositoryRegistry.active().updateProperties(principal, node.path(), updates);
        }
        ctx.response().setStatusCode(204).end();
    }

    public void listVersions(RoutingContext ctx, GatewayPrincipal principal, DavNode node, String sitePrefix) {
        if (node.isCollection()) {
            throw DavException.badRequest("Folders do not have versions");
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_VIEW_META, false);
        FilteringDavRepository repo = repositoryRegistry.active();
        String baseUrl = resolveBaseUrl(ctx);
        List<JsonObject> out = new ArrayList<>();
        if (repo.supportsVersioning()) {
            for (DavVersion v : repo.listVersions(principal, node.path())) {
                JsonObject obj = new JsonObject()
                        .put("ID", v.majorVersion() * 512 + v.minorVersion())
                        .put("VersionLabel", v.versionLabel())
                        .put("IsCurrentVersion", v.currentVersion())
                        .put("Size", v.contentLength())
                        .put("Created", v.createdAt() == null ? Instant.EPOCH.toString() : v.createdAt().toString())
                        .put("CheckInComment", "");
                if (isVerboseOData(ctx)) {
                    obj.put("__metadata", new JsonObject()
                            .put("type", "SP.FileVersion")
                            .put("uri", baseUrl + sitePrefix + "/_api/web/GetFileByServerRelativeUrl('"
                                    + node.path().value() + "')/Versions(" + (v.majorVersion() * 512 + v.minorVersion()) + ")"));
                }
                out.add(obj);
            }
        }
        sendCollection(ctx, 200, out);
    }

    public void checkOut(RoutingContext ctx, GatewayPrincipal principal, DavNode node) {
        if (node.isCollection()) {
            throw DavException.badRequest("Cannot check out a folder");
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.DOC_CHECKOUT_CHECKIN, false);
        lockManager.assertUnlockedOrTokenValid(node.path(), Set.of());
        FilteringDavRepository repo = repositoryRegistry.active();
        if (repo.supportsVersioning()) {
            repo.checkout(principal, node.path());
        }
        lockManager.acquire(node.path(), "exclusive", "0", principal.userId(), 1800L, principal.userId());
        ctx.response().setStatusCode(200).end();
    }

    public void checkIn(RoutingContext ctx, GatewayPrincipal principal, DavNode node, int checkInType) {
        if (node.isCollection()) {
            throw DavException.badRequest("Cannot check in a folder");
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.DOC_CHECKOUT_CHECKIN, false);
        // SharePoint CheckinType: 0 = MinorCheckIn, 1 = MajorCheckIn, 2 = OverwriteCheckIn
        boolean asMajor = checkInType != 0;
        FilteringDavRepository repo = repositoryRegistry.active();
        if (repo.supportsVersioning()) {
            repo.checkin(principal, node.path(), asMajor);
        }
        releaseUserLocks(node.path(), principal.userId());
        ctx.response().setStatusCode(200).end();
    }

    public void undoCheckOut(RoutingContext ctx, GatewayPrincipal principal, DavNode node) {
        if (node.isCollection()) {
            throw DavException.badRequest("Cannot undo check out on a folder");
        }
        enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.DOC_CHECKOUT_CHECKIN, false);
        FilteringDavRepository repo = repositoryRegistry.active();
        if (repo.supportsVersioning()) {
            repo.uncheckout(principal, node.path());
        }
        releaseUserLocks(node.path(), principal.userId());
        ctx.response().setStatusCode(200).end();
    }

    public void moveTo(RoutingContext ctx, GatewayPrincipal principal, DavNode source, DavPath dest, boolean overwrite) {
        enforceRbac(permissionEvaluator.evaluate(principal, source.path()), EcmCapability.NODE_MOVE_COPY, source.isCollection());
        enforceRbac(permissionEvaluator.evaluate(principal, dest.parent()), EcmCapability.NODE_MOVE_COPY, true);
        lockManager.assertSubtreeUnlockedOrTokenValid(source.path(), Set.of());
        lockManager.assertUnlockedOrTokenValid(dest.parent(), Set.of());
        repositoryRegistry.active().move(principal, source.path(), dest, overwrite);
        ctx.response().setStatusCode(200).end();
    }

    public void copyTo(RoutingContext ctx, GatewayPrincipal principal, DavNode source, DavPath dest, boolean overwrite) {
        enforceRbac(permissionEvaluator.evaluate(principal, source.path()), EcmCapability.NODE_VIEW_META, source.isCollection());
        enforceRbac(permissionEvaluator.evaluate(principal, dest.parent()), EcmCapability.NODE_MOVE_COPY, true);
        lockManager.assertSubtreeUnlockedOrTokenValid(dest, Set.of());
        lockManager.assertUnlockedOrTokenValid(dest.parent(), Set.of());
        repositoryRegistry.active().copy(principal, source.path(), dest, overwrite);
        ctx.response().setStatusCode(200).end();
    }

    public DavPath normalizeSharePointPath(String rawServerRelativeUrl, String sitePrefix) {
        String decoded = URLDecoder.decode(rawServerRelativeUrl == null ? "" : rawServerRelativeUrl, StandardCharsets.UTF_8).trim();
        if (decoded.isEmpty() || "/".equals(decoded)) {
            return DavPath.ROOT;
        }
        if (!decoded.startsWith("/")) {
            decoded = "/" + decoded;
        }
        if (!sitePrefix.isEmpty() && decoded.toLowerCase(Locale.ROOT).startsWith(sitePrefix.toLowerCase(Locale.ROOT))) {
            String stripped = decoded.substring(sitePrefix.length());
            decoded = stripped.isEmpty() ? "/" : (stripped.startsWith("/") ? stripped : "/" + stripped);
        }
        return DavPath.of(decoded);
    }

    /**
     * Parses SharePoint OData function argument strings such as
     * {@code url='doc.pdf',overwrite=true} or single unnamed {@code '/Klanten/Bakker'}.
     */
    public static Map<String, String> parseSpFunctionArgs(String rawArgs) {
        Map<String, String> result = new LinkedHashMap<>();
        if (rawArgs == null || rawArgs.isBlank()) {
            return result;
        }
        List<String> parts = splitRespectingQuotes(rawArgs);
        int positional = 0;
        for (String part : parts) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            int eq = findUnquotedEquals(trimmed);
            if (eq > 0) {
                String k = trimmed.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                String v = unquote(trimmed.substring(eq + 1).trim());
                result.put(k, v);
            } else {
                result.put("_" + (positional++), unquote(trimmed));
            }
        }
        return result;
    }

    private JsonObject toSpFolder(String baseUrl, String sitePrefix, DavNode folder) {
        String uid = DavRepository.normalizeNodeId(folder.id());
        JsonObject obj = new JsonObject()
                .put("UniqueId", uid)
                .put("Name", folder.path().isRoot() ? "" : folder.displayName())
                .put("ServerRelativeUrl", folder.path().value())
                .put("Exists", true)
                .put("TimeCreated", formatInstant(folder.createdAt()))
                .put("TimeLastModified", formatInstant(folder.lastModifiedAt()));
        obj.put("Files", new JsonObject().put("__deferred", new JsonObject()
                .put("uri", baseUrl + sitePrefix + "/_api/web/GetFolderByServerRelativeUrl('" + folder.path().value() + "')/Files")));
        obj.put("Folders", new JsonObject().put("__deferred", new JsonObject()
                .put("uri", baseUrl + sitePrefix + "/_api/web/GetFolderByServerRelativeUrl('" + folder.path().value() + "')/Folders")));
        return obj;
    }

    private JsonObject toSpFile(String baseUrl, String sitePrefix, DavDocument doc) {
        String uid = DavRepository.normalizeNodeId(doc.id());
        int[] ver = parseMajorMinor(doc.versionLabel());
        return new JsonObject()
                .put("UniqueId", uid)
                .put("Name", doc.displayName())
                .put("ServerRelativeUrl", doc.path().value())
                .put("Exists", true)
                .put("Length", String.valueOf(doc.contentLength()))
                .put("ETag", doc.etag())
                .put("TimeCreated", formatInstant(doc.createdAt()))
                .put("TimeLastModified", formatInstant(doc.lastModifiedAt()))
                .put("MajorVersion", ver[0])
                .put("MinorVersion", ver[1])
                .put("UIVersionLabel", doc.versionLabel())
                .put("CheckOutType", doc.checkedOut() ? 0 : 2) // SP: 0=Online checked out, 2=None
                .put("ContentTag", doc.etag());
    }

    private void sendEntity(
            RoutingContext ctx,
            int status,
            String baseUrl,
            String spType,
            JsonObject entity,
            String relativeUri
    ) {
        if (isVerboseOData(ctx)) {
            entity.put("__metadata", new JsonObject()
                    .put("id", baseUrl + relativeUri)
                    .put("uri", baseUrl + relativeUri)
                    .put("type", spType));
            sendSpJson(ctx, status, new JsonObject().put("d", entity));
        } else {
            sendSpJson(ctx, status, entity);
        }
    }

    private void sendCollection(RoutingContext ctx, int status, List<JsonObject> items) {
        JsonArray arr = new JsonArray(items);
        if (isVerboseOData(ctx)) {
            sendSpJson(ctx, status, new JsonObject().put("d", new JsonObject().put("results", arr)));
        } else {
            sendSpJson(ctx, status, new JsonObject().put("value", arr));
        }
    }

    public static void sendSpJson(RoutingContext ctx, int status, JsonObject payload) {
        if (ctx.response().ended()) {
            return;
        }
        String ct = isVerboseOData(ctx)
                ? "application/json;odata=verbose;charset=utf-8"
                : "application/json;odata.metadata=minimal;charset=utf-8";
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", ct)
                .end(payload.encode());
    }

    public static boolean isVerboseOData(RoutingContext ctx) {
        String accept = ctx.request().getHeader("Accept");
        return accept != null && accept.toLowerCase(Locale.ROOT).contains("odata=verbose");
    }

    private void releaseUserLocks(DavPath path, String userId) {
        for (DavLock lock : lockManager.activeLocksFor(path)) {
            if (userId.equalsIgnoreCase(lock.owner())) {
                lockManager.unlock(path, lock.token());
            }
        }
    }

    private boolean isAllowed(EffectivePermissions perms, EcmCapability cap, boolean isCollection) {
        return dispatcher.isAllowed(perms, cap, isCollection);
    }

    private void enforceRbac(EffectivePermissions perms, EcmCapability cap, boolean isCollection) {
        dispatcher.enforceRbac(perms, cap, isCollection);
    }

    private String resolveBaseUrl(RoutingContext ctx) {
        return dispatcher.resolveBaseUrl(ctx);
    }

    private static int[] parseMajorMinor(String label) {
        if (label == null || label.isBlank()) {
            return new int[]{1, 0};
        }
        String[] parts = label.split("\\.");
        try {
            int maj = Integer.parseInt(parts[0].trim());
            int min = parts.length > 1 ? Integer.parseInt(parts[1].trim()) : 0;
            return new int[]{maj, min};
        } catch (NumberFormatException e) {
            return new int[]{1, 0};
        }
    }

    private static String formatInstant(Instant instant) {
        return instant == null ? Instant.EPOCH.toString() : instant.toString();
    }

    private static List<String> splitRespectingQuotes(String s) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean inQuotes = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'') {
                if (inQuotes && i + 1 < s.length() && s.charAt(i + 1) == '\'') {
                    cur.append("''");
                    i++;
                } else {
                    inQuotes = !inQuotes;
                    cur.append(c);
                }
            } else if (c == ',' && !inQuotes) {
                out.add(cur.toString());
                cur.setLength(0);
            } else {
                cur.append(c);
            }
        }
        if (!cur.isEmpty()) {
            out.add(cur.toString());
        }
        return out;
    }

    private static int findUnquotedEquals(String s) {
        boolean inQuotes = false;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\'') {
                inQuotes = !inQuotes;
            } else if (c == '=' && !inQuotes) {
                return i;
            }
        }
        return -1;
    }

    private static String unquote(String s) {
        if (s.length() >= 2 && s.startsWith("'") && s.endsWith("'")) {
            return s.substring(1, s.length() - 1).replace("''", "'");
        }
        return s;
    }
}
