package nl.ecm.gateway.protocol.rest;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.filenet.FileNetCbrOpenSearchSetup;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchResult;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.GatewaySearchService;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AclAuditEntry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.observability.GatewayMetrics;
import nl.ecm.gateway.protocol.http.HttpStreamUtil;
import nl.ecm.gateway.protocol.http.VertxJsonBridge;
import nl.ecm.gateway.protocol.odata.GraphDriveItemMapper;
import nl.ecm.gateway.protocol.odata.ODataQueryOptions;
import nl.ecm.gateway.protocol.wopi.WopiIdentityResolver;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;
import nl.ecm.gateway.security.oidc.WebDavTokenStore;

/**
 * REST/JSON v1 content &amp; structure endpoints — protocol-agnostic JSON counterpart of WebDAV
 * running on the exact same {@link FilteringDavRepository}, policies, and RBAC evaluator.
 */
@ApplicationScoped
public class RestContentApiHandler {

    private static final int MAX_TREE_NODES = 500;

    @Inject
    GatewayConfig config;

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    RestRbacAdminApiHandler rbacAdminApi;

    @Inject
    AppStateStoreRegistry stateRegistry;

    @Inject
    GatewayMetrics metrics;

    @Inject
    FileNetCbrOpenSearchSetup fileNetCbrSetup;

    @Inject
    EffectivePermissionEvaluator permissionEvaluator;

    @Inject
    WopiIdentityResolver identityResolver;

    @Inject
    GatewaySearchService searchService;

    @Inject
    ContentDownloadRateLimiter contentDownloadRateLimiter;

    @Inject
    KeycloakOidcClient oidcClient;

    @Inject
    WebDavTokenStore webDavTokenStore;

    public void info(RoutingContext ctx, GatewayPrincipal principal) {
        FilteringDavRepository repo = repositoryRegistry.active();
        AppStateStore state = stateRegistry.active();

        ContentDownloadRateLimiter.QuotaResolution dlQuota = contentDownloadRateLimiter.resolveQuota(principal);
        JsonObject principalJson = new JsonObject()
                .put("userId", principal.userId())
                .put("displayName", principal.displayName())
                .put("authType", principal.authType().name())
                .put("roles", new JsonArray(List.copyOf(principal.roles())))
                .put("groups", new JsonArray(List.copyOf(principal.groups())))
                .put("hasBearerToken", principal.bearerToken() != null && !principal.bearerToken().isBlank())
                .put("contentDownloadLimitPerMin", dlQuota.limitPerMinute())
                .put("contentDownloadProfile", dlQuota.profileLabel());

        JsonObject payload = new JsonObject()
                .put("service", "ecm-gateway")
                .put("apiVersion", "v1")
                .put("ecmBackend", repo.backendName())
                .put("ecmReadOnly", repo.isReadOnly())
                .put("supportsVersioning", repo.supportsVersioning())
                .put("stateBackend", state.backendName())
                .put("rbacEnforced", config.rbac().enforce())
                .put("oidcConfigured", oidcClient.isConfigured())
                .put("principal", principalJson);

        if (!RuntimeMode.current().isProduction()) {
            JsonArray personas = new JsonArray();
            for (WopiIdentityResolver.DevPersona p : identityResolver.devPersonas().values()) {
                personas.add(new JsonObject()
                        .put("userId", p.userId())
                        .put("displayName", p.displayName())
                        .put("roles", new JsonArray(List.copyOf(p.roles())))
                        .put("groups", new JsonArray(List.copyOf(p.groups()))));
            }
            payload.put("devPersonas", personas);
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, payload);
    }

    public void webdavToken(RoutingContext ctx, GatewayPrincipal principal) {
        if (!principal.isKeycloakOidc() || principal.bearerToken() == null || principal.bearerToken().isBlank()) {
            throw DavException.unauthorized(
                    "Log eerst in via Keycloak/ISVD om een persoonlijk WebDAV-token op te halen."
            );
        }
        String rawJwt = principal.bearerToken().trim();
        Optional<OidcSessionStore.OidcSession> oidcSession = identityResolver.resolveOidcSession(ctx);
        String sessionId = oidcSession.map(OidcSessionStore.OidcSession::sessionId).orElse(null);
        Instant maxExpiry = null;
        if (config.filenet() != null && config.filenet().propagateOidcToken()) {
            maxExpiry = oidcSession.map(OidcSessionStore.OidcSession::expiresAt).orElse(null);
            if (maxExpiry == null) {
                maxExpiry = oidcClient.verifyJwt(rawJwt)
                        .map(claims -> claims.getLong("exp"))
                        .filter(exp -> exp != null && exp > 0L)
                        .map(Instant::ofEpochSecond)
                        .orElse(null);
            }
        }
        WebDavTokenStore.IssuedWebDavToken issued = webDavTokenStore.issue(principal, sessionId, maxExpiry);

        // Never embed a raw token on a CLI command line (leaks into PowerShell history & process lists).
        // Prompt interactively via net use * so the secret stays off argv.
        String safeHost = Optional.ofNullable(ctx.request().authority())
                .map(Object::toString)
                .filter(s -> !s.isBlank())
                .orElse("localhost:8443");
        String uncHost = safeHost.replace(":", "@SSL@");
        if (!uncHost.contains("@SSL@")) {
            uncHost = uncHost + "@SSL";
        }
        String safeNetUseCmd = "net use Z: https://" + safeHost + " /user:" + principal.userId() + " * /persistent:no";
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("userId", principal.userId())
                .put("token", issued.rawToken())
                .put("tokenType", "opaque-webdav")
                .put("expiresAt", issued.expiresAt().toString())
                .put("bearerToken", rawJwt)
                .put("webdavUrl", "https://" + safeHost + "/")
                .put("webdavUnc", "\\\\" + uncHost + "\\DavWWWRoot\\")
                .put("netUseCommand", safeNetUseCmd));
    }

    public void revokeWebdavTokens(RoutingContext ctx, GatewayPrincipal principal) {
        int revoked = webDavTokenStore.revokeByUserId(principal.userId());
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("userId", principal.userId())
                .put("revoked", revoked));
    }

    public void search(RoutingContext ctx, GatewayPrincipal principal) {
        String q = ctx.request().getParam("q");
        if (q == null || q.isBlank()) {
            throw DavException.badRequest("Query parameter 'q' is required");
        }
        DavPath basePath = parsePathParam(ctx, "/");
        String type = ctx.request().getParam("type");
        int limit = parseIntParam(ctx, "limit", 50, 1, 200);
        SearchResult result = searchService.search(principal, basePath, q, type, limit);
        RestApiRouterRegistrar.sendJson(ctx, 200, VertxJsonBridge.toVertx(result.toJson()));
    }

    public void getNode(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = parsePathParam(ctx, "/");
        FilteringDavRepository repo = repositoryRegistry.active();
        DavNode node = repo.find(principal, path)
                .orElseThrow(() -> DavException.notFound("Node not found: " + path));

        EffectivePermissions perms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(perms, EcmCapability.NODE_VIEW_META, node.isCollection());

        JsonObject json = serializeNode(node, perms, roleIndex());
        RestApiRouterRegistrar.sendJson(ctx, 200, json);
    }

    public void fileNetCbrStatus(RoutingContext ctx, GatewayPrincipal principal) {
        rbacAdminApi.requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen de FileNet CBR-status opvragen.");
        JsonObject status = VertxJsonBridge.toVertx(fileNetCbrSetup.inspectStatus(principal));
        RestApiRouterRegistrar.sendJson(ctx, 200, status);
    }

    public void setupFileNetCbr(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        rbacAdminApi.requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen FileNet CBR/OpenSearch configureren.");
        List<String> nodes = new java.util.ArrayList<>();
        JsonArray nodesArr = body.getJsonArray("clusterNodes");
        if (nodesArr != null) {
            for (int i = 0; i < nodesArr.size(); i++) {
                String n = nodesArr.getString(i);
                if (n != null && !n.isBlank()) {
                    nodes.add(n.trim());
                }
            }
        }
        List<String> analyzers = new java.util.ArrayList<>();
        JsonArray anArr = body.getJsonArray("analyzers");
        if (anArr != null) {
            for (int i = 0; i < anArr.size(); i++) {
                String a = anArr.getString(i);
                if (a != null && !a.isBlank()) {
                    analyzers.add(a.trim());
                }
            }
        }
        if (analyzers.isEmpty()) {
            analyzers = List.of("dutch", "english", "simple");
        }
        boolean isProd = RuntimeMode.current().isProduction();
        FileNetCbrOpenSearchSetup.CbrSetupRequest req = new FileNetCbrOpenSearchSetup.CbrSetupRequest(
                body.getString("clusterDisplayName", "OpenSearch-Cluster"),
                nodes,
                body.getString("principal", "admin"),
                body.getString("credential", ""),
                body.getBoolean("sslEnabled", true),
                body.getBoolean("validateServerCertificate", isProd),
                body.getBoolean("validateCertificateHost", isProd),
                body.getString("indexAreaName", "ES_IA"),
                body.getInteger("shards", 1),
                body.getInteger("replicas", 0),
                analyzers,
                body.getBoolean("enableDocumentClass", true),
                body.getBoolean("enableFolderClass", false),
                body.getBoolean("submitInitialIndexJob", true)
        );
        JsonObject res = VertxJsonBridge.toVertx(fileNetCbrSetup.configureOpenSearchCbr(principal, req));
        RestApiRouterRegistrar.sendJson(ctx, 200, res);
    }

    public void listChildren(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = parsePathParam(ctx, "/");
        ODataQueryOptions odata = ODataQueryOptions.fromRoutingContext(ctx, 100, 500);
        int offset = odata.skip();
        int limit = odata.top();

        FilteringDavRepository repo = repositoryRegistry.active();
        EffectivePermissions parentPerms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(parentPerms, EcmCapability.NODE_VIEW_META, true);

        List<DavNode> allChildren = odata.filterAndSort(repo.listChildren(principal, path));
        Map<String, RoleDefinition> roles = roleIndex();
        AppStateStore state = stateRegistry.active();

        List<DavNode> slice = odata.paginate(allChildren);
        JsonArray items = new JsonArray();
        for (DavNode child : slice) {
            EffectivePermissions childPerms = permissionEvaluator.evaluate(principal, child.path());
            if (config.rbac().enforce() && childPerms.aclConfiguredOnHierarchy()
                    && !childPerms.allows(EcmCapability.NODE_VIEW_META, child.isCollection())) {
                continue;
            }
            JsonObject item = serializeNode(child, childPerms, roles);
            item.put("aclSummary", buildAclSummary(state, child.path(), roles));
            items.add(odata.hasSelect() ? GraphDriveItemMapper.applySelect(item, odata) : item);
        }

        JsonObject payload = new JsonObject()
                .put("path", path.value())
                .put("total", allChildren.size())
                .put("offset", offset)
                .put("limit", limit)
                .put("items", items);
        if (odata.count()) {
            payload.put("@odata.count", allChildren.size());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, payload);
    }

    public void getTree(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath rootPath = parsePathParam(ctx, "/");
        int maxDepth = parseIntParam(ctx, "maxDepth", 4, 1, 8);
        FilteringDavRepository repo = repositoryRegistry.active();
        EffectivePermissions rootPerms = permissionEvaluator.evaluate(principal, rootPath);
        enforceIfEnabled(rootPerms, EcmCapability.NODE_VIEW_META, true);

        AppStateStore state = stateRegistry.active();
        Map<String, RoleDefinition> roles = roleIndex();

        DavNode rootNode = repo.find(principal, rootPath)
                .orElseThrow(() -> DavException.notFound("Folder not found: " + rootPath));
        int[] visited = {0};
        boolean[] truncated = {false};
        JsonObject tree = buildTreeNode(repo, state, principal, rootNode, roles, 0, maxDepth, visited, truncated);
        tree.put("truncated", truncated[0]);
        tree.put("visitedFolderCount", visited[0]);
        RestApiRouterRegistrar.sendJson(ctx, 200, tree);
    }

    public void createFolder(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        DavPath parentPath = DavPath.of(body.getString("parentPath", "/"));
        String name = body.getString("name");
        if (name == null || name.isBlank()) {
            throw DavException.badRequest("Missing 'name'");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, parentPath);
        enforceIfEnabled(perms, EcmCapability.NODE_MOVE_COPY, true);

        DavPath target = parentPath.resolve(name.trim());
        DavCollection created = repositoryRegistry.active().createCollection(principal, target);
        RestApiRouterRegistrar.sendJson(ctx, 201, new JsonObject()
                .put("ok", true)
                .put("node", serializeNode(created, permissionEvaluator.evaluate(principal, created.path()), roleIndex())));
    }

    public void downloadContent(RoutingContext ctx, GatewayPrincipal principal) throws Exception {
        DavPath path = parsePathParam(ctx, null);
        if (path == null || path.isRoot()) {
            throw DavException.badRequest("Query parameter 'path' is required");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(perms, EcmCapability.CONTENT_READ, false);
        // Enforce DLP blockDownload & CONTENT_DOWNLOAD on raw binary retrieval regardless of ?download=true
        enforceIfEnabled(perms, EcmCapability.CONTENT_DOWNLOAD, false);
        FolderWritePolicy parentPolicy = repositoryRegistry.active().find(principal, path.parent())
                .map(FolderWritePolicy::fromNode)
                .orElse(FolderWritePolicy.UNRESTRICTED);
        if (parentPolicy.blockDownload()) {
            throw DavException.forbidden(parentPolicy.reason().isEmpty()
                    ? "Downloaden/exporteren is geblokkeerd door DLP-beleid op map '" + path.parent().value() + "'."
                    : parentPolicy.reason());
        }
        contentDownloadRateLimiter.enforce(ctx, principal, path);

        try (DavContentStream stream = repositoryRegistry.active().openContent(principal, path);
             InputStream in = stream.stream()) {
            String safeName = path.name().replaceAll("[^A-Za-z0-9._\\- ]", "_");
            String disposition = "true".equalsIgnoreCase(ctx.request().getParam("download"))
                    ? "attachment; filename=\"" + safeName + "\""
                    : "inline";
            var res = ctx.response()
                    .setStatusCode(200)
                    .putHeader("Content-Type", stream.contentType())
                    .putHeader("Content-Disposition", disposition)
                    .putHeader("X-Content-Type-Options", "nosniff");
            HttpStreamUtil.applyActiveContentSandboxHeaders(res, stream.contentType(), path.name());
            if (stream.contentLength() >= 0) {
                res.putHeader("Content-Length", String.valueOf(stream.contentLength()));
            } else {
                res.setChunked(true);
            }
            long written = HttpStreamUtil.streamWithBackpressure(in, res, Long.MAX_VALUE);
            metrics.recordDownloadBytes("REST", written);
            res.end();
        }
    }

    public void uploadContent(RoutingContext ctx, GatewayPrincipal principal, Path tempFile) throws Exception {
        DavPath path = parsePathParam(ctx, null);
        if (path == null || path.isRoot()) {
            throw DavException.badRequest("Query parameter 'path' is required");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(perms, EcmCapability.DOC_CHECKOUT_CHECKIN, false);

        String contentType = ctx.request().getHeader("Content-Type");
        long length = Files.size(tempFile);
        FolderWritePolicy parentPolicy = repositoryRegistry.active().find(principal, path.parent())
                .map(FolderWritePolicy::fromNode)
                .orElse(FolderWritePolicy.UNRESTRICTED);
        if (parentPolicy.maxFileSizeMb() > 0 && length > parentPolicy.maxFileSizeMb() * 1024L * 1024L) {
            throw new DavException(413, "Bestand overschrijdt de maximale bestandsgrootte van "
                    + parentPolicy.maxFileSizeMb() + " MB voor map '" + path.parent().value() + "'.");
        }
        DavDocument saved;
        try (InputStream in = Files.newInputStream(tempFile)) {
            saved = repositoryRegistry.active().putDocument(
                    principal, path, in, length, contentType, null
            );
        }
        RestApiRouterRegistrar.sendJson(ctx, 201, new JsonObject()
                .put("ok", true)
                .put("node", serializeNode(saved, permissionEvaluator.evaluate(principal, saved.path()), roleIndex())));
    }

    public void deleteNode(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = parsePathParam(ctx, null);
        if (path == null || path.isRoot()) {
            throw DavException.badRequest("Query parameter 'path' is required and cannot be '/'");
        }
        FilteringDavRepository repo = repositoryRegistry.active();
        boolean isFolder = repo.find(principal, path).map(DavNode::isCollection).orElse(false);
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(perms, EcmCapability.NODE_TRASH_RESTORE, isFolder);

        repo.delete(principal, path);
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject().put("ok", true).put("deleted", path.value()));
    }

    public void listVersions(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = parsePathParam(ctx, null);
        if (path == null || path.isRoot()) {
            throw DavException.badRequest("Query parameter 'path' is required");
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(perms, EcmCapability.NODE_VIEW_META, false);

        FilteringDavRepository repo = repositoryRegistry.active();
        JsonArray arr = new JsonArray();
        if (repo.supportsVersioning()) {
            for (DavVersion v : repo.listVersions(principal, path)) {
                arr.add(new JsonObject()
                        .put("versionLabel", v.versionLabel())
                        .put("versionId", v.versionId())
                        .put("majorVersion", v.majorVersion())
                        .put("minorVersion", v.minorVersion())
                        .put("currentVersion", v.currentVersion())
                        .put("reservation", v.reservation())
                        .put("creator", v.creator())
                        .put("contentLength", v.contentLength())
                        .put("createdAt", v.createdAt().toString()));
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("path", path.value())
                .put("supportsVersioning", repo.supportsVersioning())
                .put("versions", arr));
    }

    public void getPolicy(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = parsePathParam(ctx, "/");
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(perms, EcmCapability.NODE_VIEW_META, true);
        DavNode node = repositoryRegistry.active().find(principal, path)
                .orElseThrow(() -> DavException.notFound("Folder not found: " + path));
        FolderWritePolicy policy = FolderWritePolicy.fromNode(node);
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("path", path.value())
                .put("allowFiles", policy.allowFiles())
                .put("allowSubfolders", policy.allowSubfolders())
                .put("allowedExtensions", new JsonArray(policy.allowedExtensions()))
                .put("blockDownload", policy.blockDownload())
                .put("maxFileSizeMb", policy.maxFileSizeMb())
                .put("reason", policy.reason())
                .put("restricted", policy.isRestricted()));
    }

    public void savePolicy(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        DavPath path = parsePathParam(ctx, body.getString("path", "/"));
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, path);
        enforceIfEnabled(perms, EcmCapability.ACL_MANAGE, true);

        FolderWritePolicy beforePolicy = repositoryRegistry.active().find(principal, path)
                .map(FolderWritePolicy::fromNode)
                .orElse(FolderWritePolicy.UNRESTRICTED);

        boolean allowFiles = body.getBoolean("allowFiles", true);
        boolean allowSubfolders = body.getBoolean("allowSubfolders", true);
        boolean blockDownload = Boolean.TRUE.equals(body.getBoolean("blockDownload", false));
        int maxFileSizeMb = Math.max(0, body.getInteger("maxFileSizeMb", 0));
        String extCsv = body.getString("allowedExtensionsCsv", "");
        if (extCsv.isBlank() && body.getJsonArray("allowedExtensions") != null) {
            JsonArray arr = body.getJsonArray("allowedExtensions");
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < arr.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                sb.append(arr.getString(i));
            }
            extCsv = sb.toString();
        }
        String reason = body.getString("reason", "");
        String auditTicket = body.getString("auditReason", "");
        FolderWritePolicy policy = new FolderWritePolicy(
                allowFiles, allowSubfolders, FolderWritePolicy.parseExtensions(extCsv),
                reason, blockDownload, maxFileSizeMb
        );
        repositoryRegistry.active().updateProperties(principal, path, policy.toPropertyUpdates());

        JsonObject beforeJson = new JsonObject()
                .put("allowFiles", beforePolicy.allowFiles())
                .put("allowSubfolders", beforePolicy.allowSubfolders())
                .put("allowedExtensions", new JsonArray(beforePolicy.allowedExtensions()))
                .put("blockDownload", beforePolicy.blockDownload())
                .put("maxFileSizeMb", beforePolicy.maxFileSizeMb())
                .put("reason", beforePolicy.reason());
        JsonObject afterJson = new JsonObject()
                .put("allowFiles", policy.allowFiles())
                .put("allowSubfolders", policy.allowSubfolders())
                .put("allowedExtensions", new JsonArray(policy.allowedExtensions()))
                .put("blockDownload", policy.blockDownload())
                .put("maxFileSizeMb", policy.maxFileSizeMb())
                .put("reason", policy.reason());
        stateRegistry.active().appendAclAudit(new AclAuditEntry(
                null,
                Instant.now(),
                principal.userId(),
                principal.authType().name(),
                "SAVE_POLICY",
                path.value(),
                "",
                auditTicket.isBlank() ? reason : auditTicket,
                "Gateway-beleid bijgewerkt (allowFiles=" + allowFiles + ", allowSubfolders=" + allowSubfolders
                        + ", blockDownload=" + blockDownload + ", maxFileSizeMb=" + maxFileSizeMb + ")",
                VertxJsonBridge.toJackson(beforeJson),
                VertxJsonBridge.toJackson(afterJson)
        ));

        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("path", path.value())
                .put("policy", afterJson));
    }

    private JsonObject buildTreeNode(
            FilteringDavRepository repo,
            AppStateStore state,
            GatewayPrincipal principal,
            DavNode node,
            Map<String, RoleDefinition> roles,
            int depth,
            int maxDepth,
            int[] visited,
            boolean[] truncated
    ) {
        visited[0]++;
        FolderWritePolicy policy = FolderWritePolicy.fromNode(node);
        JsonObject out = new JsonObject()
                .put("path", node.path().value())
                .put("name", node.path().isRoot() ? "/" : node.displayName())
                .put("id", node.id())
                .put("collection", node.isCollection())
                .put("policyRestricted", policy.isRestricted())
                .put("policySummary", policy.isRestricted()
                        ? (policy.reason().isEmpty() ? policy.allowedExtensionsCsv() : policy.reason())
                        : "")
                .put("aclSummary", buildAclSummary(state, node.path(), roles));

        JsonArray childFolders = new JsonArray();
        int documentCount = 0;
        if (node.isCollection() && depth < maxDepth) {
            for (DavNode child : repo.listChildren(principal, node.path())) {
                EffectivePermissions childPerms = permissionEvaluator.evaluate(principal, child.path());
                if (config.rbac().enforce() && childPerms.aclConfiguredOnHierarchy()
                        && !childPerms.allows(EcmCapability.NODE_VIEW_META, child.isCollection())) {
                    continue;
                }
                if (child.isCollection()) {
                    if (visited[0] >= MAX_TREE_NODES) {
                        truncated[0] = true;
                        break;
                    }
                    childFolders.add(buildTreeNode(repo, state, principal, child, roles, depth + 1, maxDepth, visited, truncated));
                } else {
                    documentCount++;
                }
            }
        }
        out.put("documentCount", documentCount);
        out.put("children", childFolders);
        return out;
    }

    private JsonObject buildAclSummary(AppStateStore state, DavPath path, Map<String, RoleDefinition> roles) {
        Optional<NodeAcl> local = state.findNodeAcl(path);
        boolean inherits = local.map(NodeAcl::inheritFromParent).orElse(!path.isRoot());
        List<AclAssignment> effective = permissionEvaluator.resolveEffectiveAssignments(state, path);

        Set<String> seenRoles = new LinkedHashSet<>();
        JsonArray badges = new JsonArray();
        for (AclAssignment a : effective) {
            if (seenRoles.add(a.roleId())) {
                RoleDefinition def = roles.get(a.roleId());
                if (def != null) {
                    badges.add(new JsonObject()
                            .put("roleId", def.roleId())
                            .put("shortCode", def.shortCode())
                            .put("label", def.label())
                            .put("symbol", def.symbol())
                            .put("color", def.color()));
                }
            }
        }
        return new JsonObject()
                .put("inheritFromParent", inherits)
                .put("hasLocalRules", local.isPresent() && !local.get().localAssignments().isEmpty())
                .put("assignmentCount", effective.size())
                .put("roleBadges", badges);
    }

    private JsonObject serializeNode(DavNode node, EffectivePermissions perms, Map<String, RoleDefinition> roles) {
        JsonObject props = new JsonObject();
        for (Map.Entry<DavPropertyName, String> e : node.customProperties().entrySet()) {
            props.put(e.getKey().localName(), e.getValue());
        }
        JsonObject obj = new JsonObject()
                .put("path", node.path().value())
                .put("name", node.path().isRoot() ? "/" : node.displayName())
                .put("id", node.id())
                .put("collection", node.isCollection())
                .put("createdAt", node.createdAt().toString())
                .put("lastModifiedAt", node.lastModifiedAt().toString())
                .put("etag", node.etag())
                .put("customProperties", props)
                .put("effectivePermissions", VertxJsonBridge.toVertx(perms.toJson()));
        if (node instanceof DavDocument doc) {
            obj.put("contentType", doc.contentType())
                    .put("contentLength", doc.contentLength())
                    .put("versionLabel", doc.versionLabel())
                    .put("checkedOut", doc.checkedOut());
        } else {
            FolderWritePolicy policy = FolderWritePolicy.fromNode(node);
            obj.put("policy", new JsonObject()
                    .put("allowFiles", policy.allowFiles())
                    .put("allowSubfolders", policy.allowSubfolders())
                    .put("allowedExtensions", new JsonArray(policy.allowedExtensions()))
                    .put("reason", policy.reason())
                    .put("restricted", policy.isRestricted()));
        }
        JsonArray matched = new JsonArray();
        for (String roleId : perms.matchedRoleIds()) {
            RoleDefinition def = roles.get(roleId);
            if (def != null) {
                matched.add(new JsonObject()
                        .put("roleId", def.roleId())
                        .put("label", def.label())
                        .put("symbol", def.symbol())
                        .put("color", def.color()));
            }
        }
        obj.put("matchedRoles", matched);
        return obj;
    }

    private Map<String, RoleDefinition> roleIndex() {
        Map<String, RoleDefinition> map = new LinkedHashMap<>();
        for (RoleDefinition r : stateRegistry.active().listRoles()) {
            map.put(r.roleId(), r);
        }
        return map;
    }

    private void enforceIfEnabled(EffectivePermissions perms, EcmCapability required, boolean isFolder) {
        if (!config.rbac().enforce()) {
            return;
        }
        if (!perms.aclConfiguredOnHierarchy() && !config.rbac().denyByDefault()) {
            return;
        }
        if (!perms.allows(required, isFolder)) {
            throw DavException.forbidden(
                    "Toegang geweigerd: vereiste bevoegdheid '" + required.label() + "' (" + required.name()
                            + ") ontbreekt voor gebruiker '" + perms.userId() + "' op pad '" + perms.path().value() + "'."
            );
        }
    }

    static DavPath parsePathParam(RoutingContext ctx, String fallback) {
        String raw = ctx.request().getParam("path");
        if (raw == null || raw.isBlank()) {
            return fallback == null ? null : DavPath.of(fallback);
        }
        return DavPath.of(raw);
    }

    static int parseIntParam(RoutingContext ctx, String name, int def, int min, int max) {
        String raw = ctx.request().getParam(name);
        if (raw == null || raw.isBlank()) {
            return def;
        }
        try {
            return Math.max(min, Math.min(max, Integer.parseInt(raw.trim())));
        } catch (NumberFormatException e) {
            return def;
        }
    }
}
