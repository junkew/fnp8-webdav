package nl.ecm.gateway.protocol.odata;

import java.nio.file.Path;
import java.util.Optional;

import io.vertx.core.http.HttpMethod;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Mounts the OASIS OData v4 / Microsoft Graph Files &amp; Folders protocol adapter ({@code /graph/v1.0/*})
 * onto the shared Vert.x {@link Router}.
 */
@ApplicationScoped
public class GraphODataRouterRegistrar {

    private static final Logger LOG = LoggerFactory.getLogger(GraphODataRouterRegistrar.class);
    private static final String GRAPH_PREFIX = "/graph/v1.0";

    private final GatewayConfig config;
    private final RepositoryRegistry repositoryRegistry;
    private final ODataRequestDispatcher dispatcher;
    private final GraphDriveApiHandler driveApi;
    private final GraphBatchHandler batchHandler;

    @Inject
    public GraphODataRouterRegistrar(
            GatewayConfig config,
            RepositoryRegistry repositoryRegistry,
            ODataRequestDispatcher dispatcher,
            GraphDriveApiHandler driveApi,
            GraphBatchHandler batchHandler
    ) {
        this.config = config;
        this.repositoryRegistry = repositoryRegistry;
        this.dispatcher = dispatcher;
        this.driveApi = driveApi;
        this.batchHandler = batchHandler;
    }

    void registerRoutes(@Observes Router router) {
        if (!config.odata().enabled()) {
            LOG.info("OData v4 / Microsoft Graph API disabled via gateway.odata.enabled=false");
            return;
        }

        router.get(GRAPH_PREFIX + "/$metadata").order(10).handler(ctx -> ctx.response()
                .setStatusCode(200)
                .putHeader("Content-Type", "application/xml; charset=utf-8")
                .putHeader("OData-Version", "4.0")
                .end(GraphDriveItemMapper.buildCsdlMetadataXml()));

        router.post(GRAPH_PREFIX + "/$batch").order(10).handler(ctx ->
                dispatcher.runAuthWithJson(ctx, batchHandler::handleBatch, GraphODataRouterRegistrar::sendError));

        router.get(GRAPH_PREFIX + "/drives").order(10).handler(ctx ->
                dispatcher.runAuth(ctx, driveApi::listDrives, GraphODataRouterRegistrar::sendError));
        router.get(GRAPH_PREFIX + "/drives/:driveId").order(10).handler(ctx ->
                dispatcher.runAuth(ctx, (c, p) -> driveApi.getDrive(c, p, c.pathParam("driveId")),
                        GraphODataRouterRegistrar::sendError));

        router.get(GRAPH_PREFIX + "/uploadSessions/:sessionId").order(10).handler(ctx ->
                dispatcher.runAuth(ctx, (c, p) -> driveApi.getUploadSessionStatus(c, p, c.pathParam("sessionId")),
                        GraphODataRouterRegistrar::sendError));
        router.put(GRAPH_PREFIX + "/uploadSessions/:sessionId").order(10).handler(ctx ->
                dispatcher.runAuthWithStream(ctx, "ecm-graph-chunk-",
                        (c, p, f) -> driveApi.uploadSessionChunk(c, p, c.pathParam("sessionId"), f),
                        GraphODataRouterRegistrar::sendError));
        router.delete(GRAPH_PREFIX + "/uploadSessions/:sessionId").order(10).handler(ctx ->
                dispatcher.runAuth(ctx, (c, p) -> driveApi.cancelUploadSession(c, p, c.pathParam("sessionId")),
                        GraphODataRouterRegistrar::sendError));

        router.routeWithRegex("^/graph/v1\\.0/drives/([^/]++)/(.++)$").order(20).handler(this::dispatchDriveRoute);

        LOG.info("OData v4 / Microsoft Graph Files & Folders API initialized ({}/drives/*, defaultDrive={})",
                GRAPH_PREFIX, config.odata().defaultDriveId());
    }

    private void dispatchDriveRoute(RoutingContext ctx) {
        String rawPath = ctx.request().path();
        String prefix = GRAPH_PREFIX + "/drives/";
        if (rawPath == null || !rawPath.startsWith(prefix)) {
            sendError(ctx, DavException.notFound("Unknown Graph path"));
            return;
        }
        String rest = rawPath.substring(prefix.length());
        int slash = rest.indexOf('/');
        if (slash <= 0) {
            sendError(ctx, DavException.notFound("Missing drive sub-resource"));
            return;
        }
        String driveId = rest.substring(0, slash);
        String tail = rest.substring(slash + 1);
        HttpMethod method = ctx.request().method();

        if (method == HttpMethod.PUT && (tail.endsWith("/content") || tail.endsWith(":/content"))) {
            dispatcher.runAuthWithStream(ctx, "ecm-graph-put-",
                    (c, p, tempFile) -> handleStreamedUpload(c, p, driveId, tail, tempFile),
                    GraphODataRouterRegistrar::sendError);
            return;
        }
        if (method == HttpMethod.POST || method == HttpMethod.PATCH) {
            dispatcher.runAuthWithJson(ctx,
                    (c, p, body) -> handleDriveOperation(c, p, driveId, tail, method, body),
                    GraphODataRouterRegistrar::sendError);
            return;
        }
        dispatcher.runAuth(ctx,
                (c, p) -> handleDriveOperation(c, p, driveId, tail, method, new JsonObject()),
                GraphODataRouterRegistrar::sendError);
    }

    private void handleStreamedUpload(
            RoutingContext ctx,
            GatewayPrincipal principal,
            String driveId,
            String tail,
            Path tempFile
    ) throws Exception {
        FilteringDavRepository repo = repositoryRegistry.active();
        GraphDriveApiHandler.ResolvedDrive drive = driveApi.resolveDrive(driveId, repo);
        DavPath targetPath;
        if (tail.startsWith("root:")) {
            ParsedColonPath parsed = parseColonTail(tail);
            targetPath = driveApi.resolveDriveRelativePath(drive, parsed.relativePath());
        } else if (tail.startsWith("items/")) {
            String remainder = tail.substring("items/".length());
            int slash = remainder.indexOf('/');
            String itemId = slash > 0 ? remainder.substring(0, slash) : remainder;
            DavNode existing = driveApi.resolveItemByIdOrThrow(principal, repo, drive, itemId);
            targetPath = existing.path();
        } else {
            throw DavException.notFound("Unsupported upload target: " + tail);
        }
        driveApi.uploadContent(ctx, principal, drive, targetPath, tempFile);
    }

    private void handleDriveOperation(
            RoutingContext ctx,
            GatewayPrincipal principal,
            String driveId,
            String tail,
            HttpMethod method,
            JsonObject body
    ) throws Exception {
        FilteringDavRepository repo = repositoryRegistry.active();
        GraphDriveApiHandler.ResolvedDrive drive = driveApi.resolveDrive(driveId, repo);

        if (tail.startsWith("root:")) {
            ParsedColonPath parsed = parseColonTail(tail);
            DavPath targetPath = driveApi.resolveDriveRelativePath(drive, parsed.relativePath());
            String action = parsed.action();

            if (method == HttpMethod.POST && "createUploadSession".equalsIgnoreCase(action)) {
                driveApi.createUploadSession(ctx, principal, drive, targetPath, body);
                return;
            }
            DavNode node = repo.find(principal, targetPath)
                    .orElseThrow(() -> DavException.notFound("Item not found: " + targetPath));
            dispatchNodeAction(ctx, principal, drive, node, action, method, body);
            return;
        }

        if ("root".equals(tail) || tail.startsWith("root/")) {
            String action = "root".equals(tail) ? "" : tail.substring("root/".length());
            DavNode rootNode = repo.find(principal, drive.rootPath())
                    .orElseThrow(() -> DavException.notFound("Drive root not found: " + drive.rootPath()));
            dispatchNodeAction(ctx, principal, drive, rootNode, action, method, body);
            return;
        }

        if (tail.startsWith("items/")) {
            String afterItems = tail.substring("items/".length());
            int slash = afterItems.indexOf('/');
            String itemId = slash > 0 ? afterItems.substring(0, slash) : afterItems;
            String action = slash > 0 ? afterItems.substring(slash + 1) : "";
            DavNode node = driveApi.resolveItemByIdOrThrow(principal, repo, drive, itemId);
            dispatchNodeAction(ctx, principal, drive, node, action, method, body);
            return;
        }

        throw DavException.notFound("Unsupported Graph drive path: " + tail);
    }

    private void dispatchNodeAction(
            RoutingContext ctx,
            GatewayPrincipal principal,
            GraphDriveApiHandler.ResolvedDrive drive,
            DavNode node,
            String rawAction,
            HttpMethod method,
            JsonObject body
    ) throws Exception {
        String action = rawAction == null ? "" : rawAction.trim();
        while (action.endsWith("/")) {
            action = action.substring(0, action.length() - 1);
        }

        if (action.isEmpty()) {
            if (method == HttpMethod.GET) {
                driveApi.getItem(ctx, principal, drive, node);
            } else if (method == HttpMethod.PATCH) {
                driveApi.patchItem(ctx, principal, drive, node, body);
            } else if (method == HttpMethod.DELETE) {
                driveApi.deleteItem(ctx, principal, drive, node);
            } else {
                throw DavException.methodNotAllowed("Method " + method + " not allowed on driveItem");
            }
            return;
        }

        if ("children".equalsIgnoreCase(action)) {
            if (method == HttpMethod.GET) {
                driveApi.listChildren(ctx, principal, drive, node);
            } else if (method == HttpMethod.POST) {
                driveApi.createChild(ctx, principal, drive, node, body);
            } else {
                throw DavException.methodNotAllowed("Method " + method + " not allowed on /children");
            }
            return;
        }

        if ("content".equalsIgnoreCase(action) && method == HttpMethod.GET) {
            driveApi.downloadContent(ctx, principal, node);
            return;
        }
        if ("versions".equalsIgnoreCase(action) && method == HttpMethod.GET) {
            driveApi.listVersions(ctx, principal, drive, node);
            return;
        }
        if ("permissions".equalsIgnoreCase(action) && method == HttpMethod.GET) {
            driveApi.listPermissions(ctx, principal, drive, node);
            return;
        }
        if ("listItem".equalsIgnoreCase(action) && method == HttpMethod.GET) {
            driveApi.getListItem(ctx, principal, node);
            return;
        }
        if ("listItem/fields".equalsIgnoreCase(action)) {
            if (method == HttpMethod.GET) {
                driveApi.getListItemFields(ctx, principal, node);
            } else if (method == HttpMethod.PATCH) {
                driveApi.patchListItemFields(ctx, principal, node, body);
            } else {
                throw DavException.methodNotAllowed("Method " + method + " not allowed on /listItem/fields");
            }
            return;
        }
        if ("checkout".equalsIgnoreCase(action) && method == HttpMethod.POST) {
            driveApi.checkoutItem(ctx, principal, node);
            return;
        }
        if ("checkin".equalsIgnoreCase(action) && method == HttpMethod.POST) {
            driveApi.checkinItem(ctx, principal, node, body);
            return;
        }
        if ("copy".equalsIgnoreCase(action) && method == HttpMethod.POST) {
            driveApi.copyItem(ctx, principal, drive, node, body);
            return;
        }
        if ("createUploadSession".equalsIgnoreCase(action) && method == HttpMethod.POST) {
            driveApi.createUploadSession(ctx, principal, drive, node.path(), body);
            return;
        }
        if ("delta".equalsIgnoreCase(action) && method == HttpMethod.GET) {
            driveApi.deltaItems(ctx, principal, drive, node.path());
            return;
        }

        Optional<String> searchQuery = GraphDriveApiHandler.parseSearchFunctionQuery(action);
        if (searchQuery.isPresent() && method == HttpMethod.GET) {
            driveApi.searchItems(ctx, principal, drive, node.path(), searchQuery.get());
            return;
        }
        if ("search".equalsIgnoreCase(action) && method == HttpMethod.GET) {
            String q = ctx.request().getParam("q");
            if (q == null || q.isBlank()) {
                throw DavException.badRequest("Query parameter 'q' is required for /search");
            }
            driveApi.searchItems(ctx, principal, drive, node.path(), q);
            return;
        }

        throw DavException.notFound("Unsupported Graph driveItem action: " + action);
    }

    private record ParsedColonPath(String relativePath, String action) {
    }

    private static ParsedColonPath parseColonTail(String tail) {
        String afterPrefix = tail.substring("root:".length());
        int closingColon = afterPrefix.indexOf(':');
        if (closingColon < 0) {
            return new ParsedColonPath(afterPrefix, "");
        }
        String rel = afterPrefix.substring(0, closingColon);
        String afterColon = afterPrefix.substring(closingColon + 1);
        if (afterColon.startsWith("/")) {
            afterColon = afterColon.substring(1);
        }
        return new ParsedColonPath(rel, afterColon);
    }

    private static void sendError(RoutingContext ctx, DavException ex) {
        if (ctx.response().ended()) {
            return;
        }
        int status = ex.statusCode();
        String msg = status >= 500 ? "Internal gateway error" : ex.getMessage();
        GraphDriveApiHandler.sendODataJson(ctx, status, GraphDriveItemMapper.odataError(
                GraphDriveItemMapper.mapGraphErrorCode(status), msg));
    }
}
