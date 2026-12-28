package nl.ecm.gateway.protocol.odata;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchHit;
import nl.ecm.gateway.core.domain.SearchResult;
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
 * Implements Microsoft Graph / OASIS OData v4 JSON Batching ({@code POST /graph/v1.0/$batch}).
 *
 * <p>Accepts up to 20 sub-requests per batch (official Microsoft Graph limit), respects
 * {@code dependsOn} ordering (returning {@code 424 Failed Dependency} when a prerequisite fails),
 * and executes all sub-requests in-process against the shared {@link FilteringDavRepository},
 * {@link EffectivePermissionEvaluator}, {@link LockManager}, and {@link GatewaySearchService}.
 */
@ApplicationScoped
public class GraphBatchHandler {

    private static final int MAX_BATCH_REQUESTS = 20;
    private static final String FILENET_NS = "urn:filenet:p8:props";

    private final GatewayConfig config;
    private final RepositoryRegistry repositoryRegistry;
    private final AppStateStoreRegistry stateRegistry;
    private final EffectivePermissionEvaluator permissionEvaluator;
    private final LockManager lockManager;
    private final GatewaySearchService searchService;
    private final ODataRequestDispatcher dispatcher;
    private final GraphDriveApiHandler driveApi;

    @Inject
    public GraphBatchHandler(
            GatewayConfig config,
            RepositoryRegistry repositoryRegistry,
            AppStateStoreRegistry stateRegistry,
            EffectivePermissionEvaluator permissionEvaluator,
            LockManager lockManager,
            GatewaySearchService searchService,
            ODataRequestDispatcher dispatcher,
            GraphDriveApiHandler driveApi
    ) {
        this.config = config;
        this.repositoryRegistry = repositoryRegistry;
        this.stateRegistry = stateRegistry;
        this.permissionEvaluator = permissionEvaluator;
        this.lockManager = lockManager;
        this.searchService = searchService;
        this.dispatcher = dispatcher;
        this.driveApi = driveApi;
    }

    public void handleBatch(RoutingContext ctx, GatewayPrincipal principal, JsonObject payload) {
        JsonArray requests = payload.getJsonArray("requests");
        if (requests == null || requests.isEmpty()) {
            throw DavException.badRequest("Batch payload must contain a non-empty 'requests' array");
        }
        if (requests.size() > MAX_BATCH_REQUESTS) {
            throw DavException.badRequest("Batch exceeds Microsoft Graph limit of " + MAX_BATCH_REQUESTS + " requests");
        }

        String baseUrl = dispatcher.resolveBaseUrl(ctx);
        Map<String, Integer> statusById = new HashMap<>();
        Set<String> seenIds = new LinkedHashSet<>();
        JsonArray responses = new JsonArray();

        for (int i = 0; i < requests.size(); i++) {
            JsonObject req = requests.getJsonObject(i);
            if (req == null) {
                throw DavException.badRequest("Batch request at index " + i + " must be a JSON object");
            }
            String id = req.getString("id");
            if (id == null || id.isBlank() || !seenIds.add(id)) {
                throw DavException.badRequest("Each batch request must have a unique non-empty 'id'");
            }
            String method = req.getString("method", "GET").trim().toUpperCase(Locale.ROOT);
            String url = req.getString("url", "").trim();
            if (url.isEmpty()) {
                throw DavException.badRequest("Batch request '" + id + "' is missing 'url'");
            }

            if (hasFailedDependency(req.getJsonArray("dependsOn"), statusById)) {
                statusById.put(id, 424);
                responses.add(batchResponse(id, 424,
                        GraphDriveItemMapper.odataError("failedDependency", "Prerequisite batch request failed")));
                continue;
            }

            JsonObject reqHeaders = req.getJsonObject("headers", new JsonObject());
            JsonObject reqBody = req.getValue("body") instanceof JsonObject jo ? jo : new JsonObject();
            try {
                SubResult res = executeSubRequest(baseUrl, principal, method, url, reqHeaders, reqBody);
                statusById.put(id, res.status());
                responses.add(batchResponse(id, res.status(), res.body()));
            } catch (DavException de) {
                statusById.put(id, de.statusCode());
                String msg = de.statusCode() >= 500 ? "Internal gateway error" : de.getMessage();
                responses.add(batchResponse(id, de.statusCode(),
                        GraphDriveItemMapper.odataError(GraphDriveItemMapper.mapGraphErrorCode(de.statusCode()), msg)));
            } catch (Exception e) {
                statusById.put(id, 500);
                responses.add(batchResponse(id, 500,
                        GraphDriveItemMapper.odataError("generalException", "Internal gateway error")));
            }
        }

        GraphDriveApiHandler.sendODataJson(ctx, 200, new JsonObject().put("responses", responses));
    }

    private record SubResult(int status, JsonObject body) {
    }

    private SubResult executeSubRequest(
            String baseUrl,
            GatewayPrincipal principal,
            String method,
            String rawUrl,
            JsonObject headers,
            JsonObject body
    ) {
        String normalized = rawUrl.startsWith("/graph/v1.0") ? rawUrl.substring("/graph/v1.0".length()) : rawUrl;
        if (!normalized.startsWith("/")) {
            normalized = "/" + normalized;
        }
        int qIdx = normalized.indexOf('?');
        String pathPart = qIdx >= 0 ? normalized.substring(0, qIdx) : normalized;
        Map<String, String> queryParams = parseQueryParams(qIdx >= 0 ? normalized.substring(qIdx + 1) : "");
        int maxPage = config.odata() != null ? config.odata().maxPageSize() : 200;
        ODataQueryOptions opts = ODataQueryOptions.fromMap(queryParams, Math.min(100, maxPage), maxPage);

        FilteringDavRepository repo = repositoryRegistry.active();

        if ("/drives".equalsIgnoreCase(pathPart) && "GET".equals(method)) {
            List<JsonObject> drives = new ArrayList<>();
            drives.add(GraphDriveItemMapper.toDrive(baseUrl, config.odata().defaultDriveId(),
                    config.odata().defaultDriveName(), repo.backendName(), "/"));
            for (DepartmentScope scope : stateRegistry.active().listDepartmentScopes()) {
                DavPath sp = DavPath.of(scope.rootPath());
                if (!sp.isRoot() && repo.find(principal, sp).isPresent()) {
                    drives.add(GraphDriveItemMapper.toDriveFromScope(baseUrl, scope, repo.backendName()));
                }
            }
            return new SubResult(200, GraphDriveItemMapper.collectionEnvelope(
                    baseUrl + "/graph/v1.0/$metadata#drives", drives, drives.size(), opts.count(), null, null));
        }

        if (!pathPart.startsWith("/drives/")) {
            throw DavException.notFound("Unsupported batch URL: " + rawUrl);
        }
        String rest = pathPart.substring("/drives/".length());
        int slash = rest.indexOf('/');
        if (slash < 0) {
            if (!"GET".equals(method)) {
                throw DavException.methodNotAllowed("Method " + method + " not allowed on /drives/{driveId}");
            }
            GraphDriveApiHandler.ResolvedDrive drive = driveApi.resolveDrive(rest, repo);
            return new SubResult(200, GraphDriveItemMapper.toDrive(
                    baseUrl, drive.driveId(), drive.displayName(), repo.backendName(), drive.rootPath().value()));
        }

        String driveId = rest.substring(0, slash);
        String tail = rest.substring(slash + 1);
        GraphDriveApiHandler.ResolvedDrive drive = driveApi.resolveDrive(driveId, repo);

        DavNode node;
        String action;
        if (tail.startsWith("root:")) {
            String after = tail.substring("root:".length());
            int closing = after.indexOf(':');
            String rel = closing >= 0 ? after.substring(0, closing) : after;
            action = closing >= 0 ? stripLeadingSlash(after.substring(closing + 1)) : "";
            DavPath targetPath = driveApi.resolveDriveRelativePath(drive, rel);
            node = repo.find(principal, targetPath)
                    .orElseThrow(() -> DavException.notFound("Item not found: " + targetPath));
        } else if ("root".equals(tail) || tail.startsWith("root/")) {
            action = "root".equals(tail) ? "" : tail.substring("root/".length());
            node = repo.find(principal, drive.rootPath())
                    .orElseThrow(() -> DavException.notFound("Drive root not found: " + drive.rootPath()));
        } else if (tail.startsWith("items/")) {
            String after = tail.substring("items/".length());
            int s = after.indexOf('/');
            String itemId = s >= 0 ? after.substring(0, s) : after;
            action = s >= 0 ? after.substring(s + 1) : "";
            node = driveApi.resolveItemByIdOrThrow(principal, repo, drive, itemId);
        } else {
            throw DavException.notFound("Unsupported batch drive path: " + tail);
        }

        return executeNodeSubAction(baseUrl, principal, repo, drive, node, action, method, headers, body, opts);
    }

    private SubResult executeNodeSubAction(
            String baseUrl,
            GatewayPrincipal principal,
            FilteringDavRepository repo,
            GraphDriveApiHandler.ResolvedDrive drive,
            DavNode node,
            String rawAction,
            String method,
            JsonObject headers,
            JsonObject body,
            ODataQueryOptions opts
    ) {
        String action = rawAction == null ? "" : rawAction.trim();
        while (action.endsWith("/")) {
            action = action.substring(0, action.length() - 1);
        }

        if (action.isEmpty()) {
            if ("GET".equals(method)) {
                EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
                dispatcher.enforceRbac(perms, EcmCapability.NODE_VIEW_META, node.isCollection());
                return new SubResult(200, GraphDriveItemMapper.toDriveItem(
                        baseUrl, drive.driveId(), drive.rootPath(), node, null, opts, null, null, null));
            }
            if ("PATCH".equals(method)) {
                verifyIfMatchHeader(headers, node);
                dispatcher.enforceRbac(permissionEvaluator.evaluate(principal, node.path()),
                        EcmCapability.NODE_MOVE_COPY, node.isCollection());
                String newName = body.getString("name");
                DavPath dest = (newName != null && !newName.isBlank())
                        ? node.path().parent().resolve(newName.trim())
                        : node.path();
                DavNode updated = node;
                if (!dest.equals(node.path())) {
                    lockManager.assertSubtreeUnlockedOrTokenValid(node.path(), Set.of());
                    repo.move(principal, node.path(), dest,
                            "replace".equalsIgnoreCase(body.getString("@microsoft.graph.conflictBehavior", "fail")));
                    updated = repo.find(principal, dest).orElse(node);
                }
                return new SubResult(200, GraphDriveItemMapper.toDriveItem(
                        baseUrl, drive.driveId(), drive.rootPath(), updated, null, opts, null, null, null));
            }
            if ("DELETE".equals(method)) {
                if (node.path().equals(drive.rootPath())) {
                    throw DavException.forbidden("Cannot delete drive root");
                }
                verifyIfMatchHeader(headers, node);
                dispatcher.enforceRbac(permissionEvaluator.evaluate(principal, node.path()),
                        EcmCapability.NODE_TRASH_RESTORE, node.isCollection());
                lockManager.assertSubtreeUnlockedOrTokenValid(node.path(), Set.of());
                repo.delete(principal, node.path());
                return new SubResult(204, null);
            }
            throw DavException.methodNotAllowed("Method " + method + " not supported in batch");
        }

        if ("children".equalsIgnoreCase(action)) {
            if (!node.isCollection()) {
                throw DavException.badRequest("Target item is not a folder");
            }
            if ("GET".equals(method)) {
                dispatcher.enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_VIEW_META, true);
                List<DavNode> raw = repo.queryChildren(principal, node.path(),
                        ODataFilterEvaluator.extractPushdownHint(opts.filter(), true, true, 5_000));
                List<DavNode> visible = new ArrayList<>();
                for (DavNode c : raw) {
                    if (dispatcher.isAllowed(permissionEvaluator.evaluate(principal, c.path()),
                            EcmCapability.NODE_VIEW_META, c.isCollection())) {
                        visible.add(c);
                    }
                }
                List<DavNode> filtered = opts.filterAndSort(visible);
                List<JsonObject> items = new ArrayList<>();
                for (DavNode c : opts.paginate(filtered)) {
                    items.add(GraphDriveItemMapper.toDriveItem(
                            baseUrl, drive.driveId(), drive.rootPath(), c, null, opts, null, null, null));
                }
                return new SubResult(200, GraphDriveItemMapper.collectionEnvelope(
                        baseUrl + "/graph/v1.0/$metadata#Collection(driveItem)",
                        items, filtered.size(), opts.count(), null, null));
            }
            if ("POST".equals(method)) {
                dispatcher.enforceRbac(permissionEvaluator.evaluate(principal, node.path()), EcmCapability.NODE_MOVE_COPY, true);
                String name = body.getString("name");
                if (name == null || name.isBlank()) {
                    throw DavException.badRequest("Missing 'name'");
                }
                DavPath target = node.path().resolve(name.trim());
                if (repo.find(principal, target).isPresent()
                        && "fail".equalsIgnoreCase(body.getString("@microsoft.graph.conflictBehavior", "fail"))) {
                    throw DavException.conflict("Item already exists: " + name);
                }
                DavNode created = repo.createCollection(principal, target);
                return new SubResult(201, GraphDriveItemMapper.toDriveItem(
                        baseUrl, drive.driveId(), drive.rootPath(), created, null, opts, null, null, null));
            }
        }

        if ("listItem/fields".equalsIgnoreCase(action)) {
            if ("GET".equals(method)) {
                dispatcher.enforceRbac(permissionEvaluator.evaluate(principal, node.path()),
                        EcmCapability.NODE_VIEW_META, node.isCollection());
                return new SubResult(200, GraphDriveItemMapper.extractFields(node));
            }
            if ("PATCH".equals(method)) {
                dispatcher.enforceRbac(permissionEvaluator.evaluate(principal, node.path()),
                        EcmCapability.BULK_METADATA_EDIT, node.isCollection());
                lockManager.assertUnlockedOrTokenValid(node.path(), Set.of());
                List<DavPropertyUpdate> updates = new ArrayList<>();
                for (Map.Entry<String, Object> e : body) {
                    if (e.getKey() == null || e.getKey().isBlank() || e.getKey().startsWith("@odata.")) {
                        continue;
                    }
                    DavPropertyName prop = new DavPropertyName(FILENET_NS, e.getKey().trim());
                    updates.add(e.getValue() == null
                            ? DavPropertyUpdate.remove(prop)
                            : DavPropertyUpdate.set(prop, String.valueOf(e.getValue())));
                }
                if (!updates.isEmpty()) {
                    repo.updateProperties(principal, node.path(), updates);
                }
                DavNode refreshed = repo.find(principal, node.path()).orElse(node);
                return new SubResult(200, GraphDriveItemMapper.extractFields(refreshed));
            }
        }

        if ("versions".equalsIgnoreCase(action) && "GET".equals(method)) {
            List<JsonObject> out = new ArrayList<>();
            if (!node.isCollection() && repo.supportsVersioning()) {
                for (DavVersion v : repo.listVersions(principal, node.path())) {
                    out.add(GraphDriveItemMapper.toDriveItemVersion(v));
                }
            }
            return new SubResult(200, GraphDriveItemMapper.collectionEnvelope(
                    baseUrl + "/graph/v1.0/$metadata#Collection(driveItemVersion)", out, out.size(), opts.count(), null, null));
        }

        Optional<String> searchQ = GraphDriveApiHandler.parseSearchFunctionQuery(action);
        if (searchQ.isPresent() && "GET".equals(method)) {
            SearchResult res = searchService.search(principal, node.path(), searchQ.get(), null, opts.top());
            List<JsonObject> items = new ArrayList<>();
            for (SearchHit h : res.hits()) {
                repo.find(principal, DavPath.of(h.path())).ifPresent(found ->
                        items.add(GraphDriveItemMapper.toDriveItem(
                                baseUrl, drive.driveId(), drive.rootPath(), found, null, opts, null, null, null)));
            }
            return new SubResult(200, GraphDriveItemMapper.collectionEnvelope(
                    baseUrl + "/graph/v1.0/$metadata#Collection(driveItem)", items, items.size(), opts.count(), null, null));
        }

        throw DavException.notFound("Unsupported batch action: " + action);
    }

    private static boolean hasFailedDependency(JsonArray dependsOn, Map<String, Integer> statusById) {
        if (dependsOn == null || dependsOn.isEmpty()) {
            return false;
        }
        for (int i = 0; i < dependsOn.size(); i++) {
            String depId = dependsOn.getString(i);
            Integer st = statusById.get(depId);
            if (st == null || st >= 400) {
                return true;
            }
        }
        return false;
    }

    private static JsonObject batchResponse(String id, int status, JsonObject body) {
        JsonObject out = new JsonObject()
                .put("id", id)
                .put("status", status)
                .put("headers", new JsonObject()
                        .put("Content-Type", "application/json; odata.metadata=minimal; charset=utf-8")
                        .put("OData-Version", "4.0"));
        if (body != null) {
            out.put("body", body);
        }
        return out;
    }

    private static void verifyIfMatchHeader(JsonObject headers, DavNode node) {
        if (headers == null) {
            return;
        }
        String ifMatch = null;
        for (String key : headers.fieldNames()) {
            if ("If-Match".equalsIgnoreCase(key)) {
                ifMatch = headers.getString(key);
                break;
            }
        }
        if (ifMatch == null || ifMatch.isBlank() || "*".equals(ifMatch.trim())) {
            return;
        }
        String current = node.etag() == null ? "" : node.etag().trim();
        if (!current.equals(ifMatch.trim())) {
            throw DavException.preconditionFailed("ETag mismatch: resource was modified concurrently", null);
        }
    }

    private static Map<String, String> parseQueryParams(String queryString) {
        Map<String, String> map = new LinkedHashMap<>();
        if (queryString == null || queryString.isBlank()) {
            return map;
        }
        for (String pair : queryString.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8);
                String v = URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
                map.put(k, v);
            }
        }
        return map;
    }

    private static String stripLeadingSlash(String s) {
        return s.startsWith("/") ? s.substring(1) : s;
    }
}
