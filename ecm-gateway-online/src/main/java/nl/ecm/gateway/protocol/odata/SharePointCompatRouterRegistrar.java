package nl.ecm.gateway.protocol.odata;

import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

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
 * Mounts the SharePoint 2013/2016 On-Premise &amp; SharePoint Online legacy REST compatibility
 * facade ({@code /_api/*} and {@code /sites/:siteName/_api/*}) onto the Vert.x {@link Router}.
 */
@ApplicationScoped
public class SharePointCompatRouterRegistrar {

    private static final Logger LOG = LoggerFactory.getLogger(SharePointCompatRouterRegistrar.class);

    private final GatewayConfig config;
    private final RepositoryRegistry repositoryRegistry;
    private final ODataRequestDispatcher dispatcher;
    private final SharePointCompatHandler spApi;

    @Inject
    public SharePointCompatRouterRegistrar(
            GatewayConfig config,
            RepositoryRegistry repositoryRegistry,
            ODataRequestDispatcher dispatcher,
            SharePointCompatHandler spApi
    ) {
        this.config = config;
        this.repositoryRegistry = repositoryRegistry;
        this.dispatcher = dispatcher;
        this.spApi = spApi;
    }

    void registerRoutes(@Observes Router router) {
        if (!config.odata().sharepointCompatEnabled()) {
            LOG.info("SharePoint REST compatibility facade disabled via gateway.odata.sharepoint-compat-enabled=false");
            return;
        }

        router.route("/_api/*").order(15).handler(ctx -> dispatch(ctx, ""));
        router.routeWithRegex("^/sites/([^/]++)/_api/.*+").order(15).handler(ctx -> {
            String p = ctx.request().path();
            int idx = p.indexOf("/_api/");
            String sitePrefix = idx > 0 ? p.substring(0, idx) : "";
            dispatch(ctx, sitePrefix);
        });

        LOG.info("SharePoint 2013/2016/Online REST compatibility facade initialized (/_api/web/* & /sites/:site/_api/web/*)");
    }

    private void dispatch(RoutingContext ctx, String sitePrefix) {
        String rawPath = ctx.request().path();
        int apiIdx = rawPath.indexOf("/_api/");
        if (apiIdx < 0) {
            sendError(ctx, DavException.notFound("Invalid SharePoint API path"));
            return;
        }
        String sub = rawPath.substring(apiIdx + "/_api/".length());
        String effectiveMethod = resolveEffectiveMethod(ctx);

        if ("contextinfo".equalsIgnoreCase(sub) && "POST".equals(effectiveMethod)) {
            dispatcher.runAuth(ctx, (c, p) -> spApi.contextInfo(c, sitePrefix), SharePointCompatRouterRegistrar::sendError);
            return;
        }
        if ("web".equalsIgnoreCase(sub) || "web/".equalsIgnoreCase(sub)) {
            dispatcher.runAuth(ctx, (c, p) -> spApi.getWebInfo(c, sitePrefix), SharePointCompatRouterRegistrar::sendError);
            return;
        }
        if (!sub.toLowerCase(Locale.ROOT).startsWith("web/")) {
            sendError(ctx, DavException.notFound("Unsupported SharePoint endpoint: /_api/" + sub));
            return;
        }

        String webTail = sub.substring("web/".length());
        String lowerTail = webTail.toLowerCase(Locale.ROOT);

        boolean isFileAdd = "POST".equals(effectiveMethod)
                && (lowerTail.contains("/files/add(") || lowerTail.contains("/files/addusingpath("));
        boolean isValuePut = "PUT".equals(effectiveMethod) && lowerTail.endsWith("/$value");
        if (isFileAdd || isValuePut) {
            dispatcher.runAuthWithStream(ctx, "ecm-sp-put-",
                    (c, p, tempFile) -> handleStreamedUpload(c, p, webTail, sitePrefix, isValuePut, tempFile),
                    SharePointCompatRouterRegistrar::sendError);
            return;
        }

        if ("POST".equals(effectiveMethod) || "PATCH".equals(effectiveMethod) || "MERGE".equals(effectiveMethod)) {
            dispatcher.runAuthWithJson(ctx,
                    (c, p, body) -> handleWebRequest(c, p, webTail, sitePrefix, effectiveMethod, body),
                    SharePointCompatRouterRegistrar::sendError);
            return;
        }

        dispatcher.runAuth(ctx,
                (c, p) -> handleWebRequest(c, p, webTail, sitePrefix, effectiveMethod, new JsonObject()),
                SharePointCompatRouterRegistrar::sendError);
    }

    private void handleStreamedUpload(
            RoutingContext ctx,
            GatewayPrincipal principal,
            String webTail,
            String sitePrefix,
            boolean isValuePut,
            Path tempFile
    ) throws Exception {
        if (isValuePut) {
            String baseSegment = webTail.substring(0, webTail.length() - "/$value".length());
            DavNode target = resolveTargetNode(principal, baseSegment, sitePrefix);
            spApi.uploadFile(ctx, principal, target.path(), true, tempFile, sitePrefix);
            return;
        }

        int filesIdx = webTail.toLowerCase(Locale.ROOT).indexOf("/files/");
        String folderExpr = webTail.substring(0, filesIdx);
        String addExpr = webTail.substring(filesIdx + "/files/".length());

        DavPath parentFolder = resolveFolderPath(principal, folderExpr, sitePrefix);
        Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(addExpr));
        String fileName = firstNonBlank(args.get("url"), args.get("decodedurl"), args.get("_0"),
                ctx.request().getParam("url"));
        if (fileName == null || fileName.isBlank()) {
            throw DavException.badRequest("Missing 'url' file name in Files/Add(...)");
        }
        String overwriteRaw = firstNonBlank(args.get("overwrite"), args.get("_1"), "false");
        boolean overwrite = "true".equalsIgnoreCase(overwriteRaw);
        DavPath targetPath = parentFolder.resolve(fileName.trim());
        spApi.uploadFile(ctx, principal, targetPath, overwrite, tempFile, sitePrefix);
    }

    private void handleWebRequest(
            RoutingContext ctx,
            GatewayPrincipal principal,
            String webTail,
            String sitePrefix,
            String method,
            JsonObject body
    ) throws Exception {
        String lower = webTail.toLowerCase(Locale.ROOT);

        if ("folders".equals(lower)) {
            if ("GET".equals(method)) {
                spApi.listFolders(ctx, principal, DavPath.ROOT, sitePrefix);
            } else if ("POST".equals(method)) {
                String srvRel = body.getString("ServerRelativeUrl");
                if (srvRel == null || srvRel.isBlank()) {
                    throw DavException.badRequest("Missing 'ServerRelativeUrl' in POST /_api/web/Folders body");
                }
                spApi.createFolder(ctx, principal, spApi.normalizeSharePointPath(srvRel, sitePrefix), sitePrefix);
            } else {
                throw DavException.methodNotAllowed("Method " + method + " not allowed on /_api/web/Folders");
            }
            return;
        }
        if (lower.startsWith("folders/add(") && "POST".equals(method)) {
            Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(webTail));
            String url = firstNonBlank(args.get("url"), args.get("_0"));
            if (url == null || url.isBlank()) {
                throw DavException.badRequest("Missing folder path in Folders/Add(...)");
            }
            spApi.createFolder(ctx, principal, spApi.normalizeSharePointPath(url, sitePrefix), sitePrefix);
            return;
        }

        // /_api/web/Lists and /_api/web/Lists/GetByTitle('Documents')[/Items|/RootFolder...]
        if ("lists".equals(lower) && "GET".equals(method)) {
            spApi.listDocumentLibraries(ctx, principal, sitePrefix);
            return;
        }
        if (lower.startsWith("lists/getbytitle(")) {
            handleListRoute(ctx, principal, webTail.substring("lists/".length()), sitePrefix, method, body);
            return;
        }

        SelectorAndAction split = splitSelectorAndAction(webTail);
        String selectorLower = split.selector().toLowerCase(Locale.ROOT);
        String action = split.action();
        String actionLower = action.toLowerCase(Locale.ROOT);

        boolean isFolderSelector = selectorLower.startsWith("getfolderbyserverrelativeurl(")
                || selectorLower.startsWith("getfolderbyserverrelativepath(")
                || selectorLower.startsWith("getfolderbyid(");
        boolean isFileSelector = selectorLower.startsWith("getfilebyserverrelativeurl(")
                || selectorLower.startsWith("getfilebyserverrelativepath(")
                || selectorLower.startsWith("getfilebyid(");

        if (!isFolderSelector && !isFileSelector) {
            throw DavException.notFound("Unsupported SharePoint selector: " + split.selector());
        }

        DavNode node = resolveTargetNode(principal, split.selector(), sitePrefix);

        if (action.isEmpty()) {
            if ("GET".equals(method)) {
                if (isFolderSelector) {
                    spApi.getFolder(ctx, principal, node, sitePrefix);
                } else {
                    spApi.getFile(ctx, principal, node, sitePrefix);
                }
            } else if ("DELETE".equals(method)) {
                spApi.deleteNode(ctx, principal, node);
            } else {
                throw DavException.methodNotAllowed("Method " + method + " not allowed on " + split.selector());
            }
            return;
        }

        if ("recycle()".equals(actionLower) || "recycle".equals(actionLower)) {
            spApi.deleteNode(ctx, principal, node);
            return;
        }
        if ("listitemallfields".equals(actionLower)) {
            if ("GET".equals(method)) {
                spApi.getListItemAllFields(ctx, principal, node, sitePrefix);
            } else if ("POST".equals(method) || "PATCH".equals(method) || "MERGE".equals(method)) {
                spApi.updateListItemAllFields(ctx, principal, node, body);
            } else {
                throw DavException.methodNotAllowed("Method " + method + " not allowed on ListItemAllFields");
            }
            return;
        }

        if (isFolderSelector) {
            dispatchFolderAction(ctx, principal, node, action, actionLower, sitePrefix, method, body);
        } else {
            dispatchFileAction(ctx, principal, node, action, actionLower, sitePrefix, method);
        }
    }

    private void dispatchFolderAction(
            RoutingContext ctx,
            GatewayPrincipal principal,
            DavNode node,
            String action,
            String actionLower,
            String sitePrefix,
            String method,
            JsonObject body
    ) {
        if ("folders".equals(actionLower)) {
            if ("GET".equals(method)) {
                spApi.listFolders(ctx, principal, node.path(), sitePrefix);
                return;
            }
            if ("POST".equals(method)) {
                String srvRel = body.getString("ServerRelativeUrl");
                if (srvRel == null || srvRel.isBlank()) {
                    throw DavException.badRequest("Missing 'ServerRelativeUrl'");
                }
                DavPath target = srvRel.startsWith("/")
                        ? spApi.normalizeSharePointPath(srvRel, sitePrefix)
                        : node.path().resolve(srvRel.trim());
                spApi.createFolder(ctx, principal, target, sitePrefix);
                return;
            }
        }
        if (actionLower.startsWith("folders/add(") && "POST".equals(method)) {
            Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(action));
            String child = firstNonBlank(args.get("url"), args.get("_0"));
            if (child == null || child.isBlank()) {
                throw DavException.badRequest("Missing child folder name in Folders/Add(...)");
            }
            DavPath target = child.startsWith("/")
                    ? spApi.normalizeSharePointPath(child, sitePrefix)
                    : node.path().resolve(child.trim());
            spApi.createFolder(ctx, principal, target, sitePrefix);
            return;
        }
        if ("files".equals(actionLower) && "GET".equals(method)) {
            spApi.listFiles(ctx, principal, node.path(), sitePrefix);
            return;
        }
        throw DavException.notFound("Unsupported SharePoint folder action: " + action);
    }

    private void dispatchFileAction(
            RoutingContext ctx,
            GatewayPrincipal principal,
            DavNode node,
            String action,
            String actionLower,
            String sitePrefix,
            String method
    ) throws Exception {
        if (("$value".equals(actionLower) || "openbinarystream".equals(actionLower)
                || "openbinarystream()".equals(actionLower)) && "GET".equals(method)) {
            spApi.downloadFileValue(ctx, principal, node);
            return;
        }
        if ("versions".equals(actionLower) && "GET".equals(method)) {
            spApi.listVersions(ctx, principal, node, sitePrefix);
            return;
        }
        if (("checkout()".equals(actionLower) || "checkout".equals(actionLower)) && "POST".equals(method)) {
            spApi.checkOut(ctx, principal, node);
            return;
        }
        if ((actionLower.startsWith("checkin(") || "checkin".equals(actionLower)) && "POST".equals(method)) {
            Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(action));
            String typeRaw = firstNonBlank(args.get("checkintype"), args.get("_1"), "1");
            spApi.checkIn(ctx, principal, node, parseIntSafe(typeRaw, 1));
            return;
        }
        if (("undocheckout()".equals(actionLower) || "undocheckout".equals(actionLower)) && "POST".equals(method)) {
            spApi.undoCheckOut(ctx, principal, node);
            return;
        }
        if (actionLower.startsWith("moveto(") && "POST".equals(method)) {
            Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(action));
            String newUrl = firstNonBlank(args.get("newurl"), args.get("_0"));
            if (newUrl == null || newUrl.isBlank()) {
                throw DavException.badRequest("Missing 'newurl' in MoveTo(...)");
            }
            int flags = parseIntSafe(firstNonBlank(args.get("flags"), args.get("_1"), "0"), 0);
            spApi.moveTo(ctx, principal, node, spApi.normalizeSharePointPath(newUrl, sitePrefix), (flags & 1) == 1);
            return;
        }
        if (actionLower.startsWith("copyto(") && "POST".equals(method)) {
            Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(action));
            String newUrl = firstNonBlank(args.get("strnewurl"), args.get("newurl"), args.get("_0"));
            if (newUrl == null || newUrl.isBlank()) {
                throw DavException.badRequest("Missing 'strnewurl' in CopyTo(...)");
            }
            boolean overwrite = "true".equalsIgnoreCase(firstNonBlank(args.get("boverwrite"), args.get("_1"), "false"));
            spApi.copyTo(ctx, principal, node, spApi.normalizeSharePointPath(newUrl, sitePrefix), overwrite);
            return;
        }
        throw DavException.notFound("Unsupported SharePoint file action: " + action);
    }

    private void handleListRoute(
            RoutingContext ctx,
            GatewayPrincipal principal,
            String listTail,
            String sitePrefix,
            String method,
            JsonObject body
    ) {
        SelectorAndAction split = splitSelectorAndAction(listTail);
        Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(split.selector()));
        String title = firstNonBlank(args.get("title"), args.get("_0"));
        if (title == null || title.isBlank()) {
            throw DavException.badRequest("Missing list title in GetByTitle(...)");
        }
        String action = split.action();
        String actionLower = action.toLowerCase(Locale.ROOT);

        if (action.isEmpty() && "GET".equals(method)) {
            spApi.getDocumentLibrary(ctx, principal, title, sitePrefix);
            return;
        }
        if ("items".equals(actionLower) && "GET".equals(method)) {
            spApi.listLibraryItems(ctx, principal, title, sitePrefix);
            return;
        }
        if (actionLower.startsWith("items(")) {
            Map<String, String> itemArgs = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(action));
            String itemId = firstNonBlank(itemArgs.get("id"), itemArgs.get("_0"));
            if (itemId == null || itemId.isBlank()) {
                throw DavException.badRequest("Missing item identifier in Items(...)");
            }
            if ("GET".equals(method)) {
                spApi.getLibraryItemById(ctx, principal, title, itemId, sitePrefix);
                return;
            }
            DavNode node = repositoryRegistry.active().findById(principal, itemId)
                    .orElseThrow(() -> DavException.notFound("List item not found: " + itemId));
            if ("POST".equals(method) || "PATCH".equals(method) || "MERGE".equals(method)) {
                spApi.updateListItemAllFields(ctx, principal, node, body);
                return;
            }
            if ("DELETE".equals(method)) {
                spApi.deleteNode(ctx, principal, node);
                return;
            }
        }
        if ("rootfolder".equals(actionLower) || actionLower.startsWith("rootfolder/")) {
            FilteringDavRepository repo = repositoryRegistry.active();
            SharePointCompatHandler.ResolvedList list = spApi.resolveListByTitle(title, repo, principal);
            DavNode rootNode = repo.find(principal, list.rootPath())
                    .orElseThrow(() -> DavException.notFound("Library root folder not found: " + list.rootPath()));
            if ("rootfolder".equals(actionLower) && "GET".equals(method)) {
                spApi.getFolder(ctx, principal, rootNode, sitePrefix);
                return;
            }
            String subAction = action.substring("rootfolder/".length());
            dispatchFolderAction(ctx, principal, rootNode, subAction, subAction.toLowerCase(Locale.ROOT), sitePrefix, method, body);
            return;
        }
        throw DavException.notFound("Unsupported SharePoint list action: " + action);
    }

    private DavNode resolveTargetNode(GatewayPrincipal principal, String selector, String sitePrefix) {
        FilteringDavRepository repo = repositoryRegistry.active();
        String lower = selector.toLowerCase(Locale.ROOT);
        Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(selector));

        if (lower.startsWith("getfolderbyid(") || lower.startsWith("getfilebyid(")) {
            String id = firstNonBlank(args.get("uniqueid"), args.get("id"), args.get("_0"));
            if (id == null || id.isBlank()) {
                throw DavException.badRequest("Missing GUID in " + selector);
            }
            return repo.findById(principal, id)
                    .orElseThrow(() -> DavException.notFound("Item not found for UniqueId: " + id));
        }

        String rawUrl = firstNonBlank(args.get("decodedurl"), args.get("serverrelativeurl"), args.get("_0"));
        if (rawUrl == null) {
            throw DavException.badRequest("Missing ServerRelativeUrl in " + selector);
        }
        DavPath path = spApi.normalizeSharePointPath(rawUrl, sitePrefix);
        return repo.find(principal, path)
                .orElseThrow(() -> DavException.notFound("Item not found: " + path));
    }

    private DavPath resolveFolderPath(GatewayPrincipal principal, String folderSelector, String sitePrefix) {
        String lower = folderSelector == null ? "" : folderSelector.trim().toLowerCase(Locale.ROOT);
        if ("rootfolder".equals(lower)) {
            return DavPath.ROOT;
        }
        if (lower.startsWith("lists/getbytitle(") && lower.endsWith("/rootfolder")) {
            String listTail = folderSelector.trim().substring("lists/".length());
            SelectorAndAction split = splitSelectorAndAction(listTail);
            Map<String, String> args = SharePointCompatHandler.parseSpFunctionArgs(extractParenContent(split.selector()));
            String title = firstNonBlank(args.get("title"), args.get("_0"));
            if (title == null || title.isBlank()) {
                throw DavException.badRequest("Missing list title in GetByTitle(...)");
            }
            SharePointCompatHandler.ResolvedList list = spApi.resolveListByTitle(title, repositoryRegistry.active(), principal);
            return list.rootPath();
        }
        DavNode node = resolveTargetNode(principal, folderSelector, sitePrefix);
        if (!node.isCollection()) {
            throw DavException.badRequest("Target is not a folder: " + node.path());
        }
        return node.path();
    }

    private record SelectorAndAction(String selector, String action) {
    }

    private static SelectorAndAction splitSelectorAndAction(String tail) {
        boolean inQuotes = false;
        int parenDepth = 0;
        for (int i = 0; i < tail.length(); i++) {
            char c = tail.charAt(i);
            if (c == '\'') {
                inQuotes = !inQuotes;
            } else if (!inQuotes) {
                if (c == '(') {
                    parenDepth++;
                } else if (c == ')' && parenDepth > 0) {
                    parenDepth--;
                } else if (c == '/' && parenDepth == 0) {
                    return new SelectorAndAction(tail.substring(0, i), tail.substring(i + 1));
                }
            }
        }
        return new SelectorAndAction(tail, "");
    }

    private static String extractParenContent(String expr) {
        int open = expr.indexOf('(');
        int close = expr.lastIndexOf(')');
        if (open < 0 || close <= open) {
            return "";
        }
        return expr.substring(open + 1, close);
    }

    private static String resolveEffectiveMethod(RoutingContext ctx) {
        HttpMethod method = ctx.request().method();
        if (method == HttpMethod.POST) {
            String override = ctx.request().getHeader("X-HTTP-Method");
            if (override != null && !override.isBlank()) {
                return override.trim().toUpperCase(Locale.ROOT);
            }
        }
        return method.name();
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return null;
    }

    private static int parseIntSafe(String raw, int fallback) {
        try {
            return Integer.parseInt(raw.trim());
        } catch (Exception e) {
            return fallback;
        }
    }

    private static void sendError(RoutingContext ctx, DavException ex) {
        if (ctx.response().ended()) {
            return;
        }
        int status = ex.statusCode();
        String msg = status >= 500 ? "Internal gateway error" : (ex.getMessage() == null ? "" : ex.getMessage());
        JsonObject err;
        if (SharePointCompatHandler.isVerboseOData(ctx)) {
            err = new JsonObject().put("error", new JsonObject()
                    .put("code", String.valueOf(status))
                    .put("message", new JsonObject().put("lang", "en-US").put("value", msg)));
        } else {
            err = GraphDriveItemMapper.odataError(GraphDriveItemMapper.mapGraphErrorCode(status), msg);
        }
        SharePointCompatHandler.sendSpJson(ctx, status, err);
    }
}
