package nl.ecm.gateway.protocol.rest;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import io.vertx.core.Context;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.observability.GatewayMetrics;
import nl.ecm.gateway.protocol.http.TempFileUploadStreamer;
import nl.ecm.gateway.protocol.wopi.WopiIdentityResolver;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.RedirectUrlValidator;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Mounts the headless REST/JSON + OpenAPI v1 API ({@code /api/v1/*}) on top of the exact same
 * {@code FilteringDavRepository}, {@code AppStateStore}, and {@code EffectivePermissionEvaluator}
 * used by WebDAV and WOPI.
 */
@ApplicationScoped
public class RestApiRouterRegistrar {

    private static final Logger LOG = LoggerFactory.getLogger(RestApiRouterRegistrar.class);
    private static final int MAX_JSON_BODY_BYTES = 2 * 1024 * 1024;
    private static final Set<String> ALLOWED_DEV_ORIGINS = Set.of(
            "https://localhost:8444",
            "https://127.0.0.1:8444",
            "https://localhost:8443",
            "http://localhost:8081",
            "http://127.0.0.1:8081",
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost:8080"
    );

    private final GatewayConfig config;
    private final WopiIdentityResolver identityResolver;
    private final VirtualThreadExecutor virtualThreads;
    private final TempFileUploadStreamer uploadStreamer;
    private final GatewayMetrics metrics;
    private final RestContentApiHandler contentApi;
    private final RestRbacAdminApiHandler rbacApi;
    private final RestRoleAndScopeApiHandler roleScopeApi;
    private final RestDirectoryApiHandler directoryApi;
    private final RestUserStateApiHandler userStateApi;
    private final SecurityAlertEmitter alertEmitter;
    private final nl.ecm.gateway.observability.GatewayWireTapFilter wireTapFilter;

    @Inject
    public RestApiRouterRegistrar(
            GatewayConfig config,
            WopiIdentityResolver identityResolver,
            VirtualThreadExecutor virtualThreads,
            TempFileUploadStreamer uploadStreamer,
            GatewayMetrics metrics,
            RestContentApiHandler contentApi,
            RestRbacAdminApiHandler rbacApi,
            RestRoleAndScopeApiHandler roleScopeApi,
            RestDirectoryApiHandler directoryApi,
            RestUserStateApiHandler userStateApi,
            SecurityAlertEmitter alertEmitter,
            nl.ecm.gateway.observability.GatewayWireTapFilter wireTapFilter
    ) {
        this.config = config;
        this.identityResolver = identityResolver;
        this.virtualThreads = virtualThreads;
        this.uploadStreamer = uploadStreamer;
        this.metrics = metrics;
        this.contentApi = contentApi;
        this.rbacApi = rbacApi;
        this.roleScopeApi = roleScopeApi;
        this.directoryApi = directoryApi;
        this.userStateApi = userStateApi;
        this.alertEmitter = alertEmitter;
        this.wireTapFilter = wireTapFilter;
    }

    void registerRoutes(@Observes Router router) {
        router.route("/api/v1/*").order(-700).handler(this::applyCorsAndHeaders);

        // Public OpenAPI 3.0.3 schema for TypeScript / client codegen
        router.get("/api/v1/openapi.json").order(10).handler(ctx ->
                sendJson(ctx, 200, OpenApiSpecGenerator.buildSpec(config)));

        // Gateway info & caller identity
        router.get("/api/v1/info").order(10).handler(ctx -> runAuth(ctx, contentApi::info));
        router.get("/api/v1/auth/webdav-token").order(10).handler(ctx -> runAuth(ctx, contentApi::webdavToken));
        router.delete("/api/v1/auth/webdav-token").order(10).handler(ctx -> runAuth(ctx, contentApi::revokeWebdavTokens));

        // Content & Structure (REST/JSON counterpart of WebDAV)
        router.get("/api/v1/search").order(10).handler(ctx -> runAuth(ctx, contentApi::search));
        router.get("/api/v1/search/filenet/cbr-status").order(10).handler(ctx -> runAuth(ctx, contentApi::fileNetCbrStatus));
        router.post("/api/v1/search/filenet/setup-cbr").order(10).handler(ctx -> runAuthWithBody(ctx, contentApi::setupFileNetCbr));
        router.get("/api/v1/nodes").order(10).handler(ctx -> runAuth(ctx, contentApi::getNode));
        router.get("/api/v1/nodes/children").order(10).handler(ctx -> runAuth(ctx, contentApi::listChildren));
        router.get("/api/v1/nodes/tree").order(10).handler(ctx -> runAuth(ctx, contentApi::getTree));
        router.post("/api/v1/nodes/folder").order(10).handler(ctx -> runAuthWithBody(ctx, contentApi::createFolder));
        router.get("/api/v1/nodes/content").order(10).handler(ctx -> runAuth(ctx, contentApi::downloadContent));
        router.put("/api/v1/nodes/content").order(10).handler(ctx -> runAuthWithStreamedBody(ctx, contentApi::uploadContent));
        router.delete("/api/v1/nodes").order(10).handler(ctx -> runAuth(ctx, contentApi::deleteNode));
        router.get("/api/v1/nodes/versions").order(10).handler(ctx -> runAuth(ctx, contentApi::listVersions));
        router.get("/api/v1/nodes/policy").order(10).handler(ctx -> runAuth(ctx, contentApi::getPolicy));
        router.put("/api/v1/nodes/policy").order(10).handler(ctx -> runAuthWithBody(ctx, contentApi::savePolicy));

        // Capabilities, Configurable Role Catalog & Live Directory Overview (Phases 1 & 2)
        router.get("/api/v1/admin/context").order(10).handler(ctx -> runAuth(ctx, roleScopeApi::getAdminContext));
        router.get("/api/v1/capabilities").order(10).handler(ctx -> runAuth(ctx, roleScopeApi::listCapabilities));
        router.get("/api/v1/directory/groups").order(10).handler(ctx -> runAuth(ctx, directoryApi::listDirectoryGroups));
        router.get("/api/v1/directory/users").order(10).handler(ctx -> runAuth(ctx, directoryApi::listDirectoryUsers));
        router.get("/api/v1/directory/users/groups").order(10).handler(ctx -> runAuth(ctx, directoryApi::resolveDirectoryUserGroups));
        router.get("/api/v1/scopes").order(10).handler(ctx -> runAuth(ctx, roleScopeApi::listScopes));
        router.put("/api/v1/scopes/:scopeId").order(10).handler(ctx -> runAuthWithBody(ctx, roleScopeApi::saveScope));
        router.delete("/api/v1/scopes/:scopeId").order(10).handler(ctx -> runAuth(ctx, roleScopeApi::deleteScope));
        router.get("/api/v1/roles").order(10).handler(ctx -> runAuth(ctx, roleScopeApi::listRoles));
        router.put("/api/v1/roles/:roleId").order(10).handler(ctx -> runAuthWithBody(ctx, roleScopeApi::saveRole));
        router.delete("/api/v1/roles/:roleId").order(10).handler(ctx -> runAuth(ctx, roleScopeApi::deleteRole));
        router.post("/api/v1/roles/reset").order(10).handler(ctx -> runAuth(ctx, roleScopeApi::resetRoles));

        // Node ACL Management, Direct FileNet CPE Source-of-Truth, Simulator & Governance Tools
        router.get("/api/v1/acl").order(10).handler(ctx -> runAuth(ctx, rbacApi::getNodeAcl));
        router.put("/api/v1/acl").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::saveNodeAcl));
        router.put("/api/v1/acl/native").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::saveDirectNativeAcl));
        router.delete("/api/v1/acl").order(10).handler(ctx -> runAuth(ctx, rbacApi::deleteNodeAcl));
        router.post("/api/v1/acl/link-documents").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::linkDocumentsToSecurityFolder));
        router.post("/api/v1/acl/scan-subtree").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::scanSubtreeNativeAcls));
        router.post("/api/v1/acl/simulate").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::simulate));
        router.post("/api/v1/acl/copy").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::copyNodeAcl));
        router.post("/api/v1/acl/replace-group").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::replaceGroupInSubtree));
        router.get("/api/v1/acl/audit").order(10).handler(ctx -> runAuth(ctx, rbacApi::auditSubtreeAcls));
        router.get("/api/v1/acl/audit-log").order(10).handler(ctx -> runAuth(ctx, rbacApi::listAclAuditLog));

        // Per-User App State (Favorites & Subscriptions — PostgreSQL or Filesystem)
        router.get("/api/v1/favorites").order(10).handler(ctx -> runAuth(ctx, userStateApi::listFavorites));
        router.post("/api/v1/favorites").order(10).handler(ctx -> runAuthWithBody(ctx, userStateApi::saveFavorite));
        router.delete("/api/v1/favorites").order(10).handler(ctx -> runAuth(ctx, userStateApi::removeFavorite));

        router.get("/api/v1/subscriptions").order(10).handler(ctx -> runAuth(ctx, userStateApi::listSubscriptions));
        router.post("/api/v1/subscriptions").order(10).handler(ctx -> runAuthWithBody(ctx, userStateApi::saveSubscription));
        router.delete("/api/v1/subscriptions").order(10).handler(ctx -> runAuth(ctx, userStateApi::removeSubscription));

        LOG.info("REST/JSON v1 API initialized (/api/v1/*, stateBackend={}, rbacEnforce={})",
                config.state().backend(), config.rbac().enforce());
    }

    private void applyCorsAndHeaders(RoutingContext ctx) {
        long startNanos = System.nanoTime();
        ctx.addBodyEndHandler(v -> {
            long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
            metrics.recordRequest("REST", ctx.request().method().name(), ctx.response().getStatusCode(), durationMs);
            if (wireTapFilter != null) {
                wireTapFilter.logRestExchange(ctx, durationMs);
            }
        });
        String origin = ctx.request().getHeader("Origin");
        if (!RuntimeMode.current().isProduction()
                && origin != null
                && ALLOWED_DEV_ORIGINS.contains(origin.trim())) {
            ctx.response()
                    .putHeader("Access-Control-Allow-Origin", origin.trim())
                    .putHeader("Vary", "Origin")
                    .putHeader("Access-Control-Allow-Credentials", "true")
                    .putHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
                    .putHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Wopi-Dev-User, X-Requested-With");
        }
        if (ctx.request().method() == HttpMethod.OPTIONS) {
            ctx.response().setStatusCode(204).end();
            return;
        }
        if (isMutatingMethod(ctx.request().method()) && !isCsrfSafe(ctx)) {
            alertEmitter.emit(
                    SecurityAlertEmitter.AlertType.CSRF_ORIGIN_MISMATCH,
                    SecurityAlertEmitter.Severity.HIGH,
                    ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP),
                    ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                    ctx.request().method().name(),
                    ctx.request().path(),
                    "Blocked cross-origin CSRF mutation on REST API (Origin=" + origin + ")"
            );
            sendError(ctx, DavException.forbidden("CSRF protection: cross-origin state-changing request rejected"));
            return;
        }
        ctx.next();
    }

    private boolean isCsrfSafe(RoutingContext ctx) {
        String origin = ctx.request().getHeader("Origin");
        String referer = ctx.request().getHeader("Referer");
        boolean hasOriginOrReferer = (origin != null && !origin.isBlank()) || (referer != null && !referer.isBlank());
        if (hasOriginOrReferer) {
            if (!RuntimeMode.current().isProduction() && origin != null && ALLOWED_DEV_ORIGINS.contains(origin.trim())) {
                return true;
            }
            return RedirectUrlValidator.isSameOriginBrowserRequest(ctx, config.security().trustForwardedHeaders());
        }
        // In production, if authenticating via browser session cookie without explicit Bearer token,
        // require either Origin/Referer (checked above) or an explicit custom anti-CSRF header.
        if (RuntimeMode.current().isProduction()) {
            String auth = ctx.request().getHeader("Authorization");
            boolean hasBearer = auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7);
            boolean hasSessionCookie = ctx.request().getCookie(KeycloakOidcClient.SESSION_COOKIE) != null;
            if (hasSessionCookie && !hasBearer) {
                String xrw = ctx.request().getHeader("X-Requested-With");
                return xrw != null && !xrw.isBlank();
            }
        }
        return true;
    }

    private static boolean isMutatingMethod(HttpMethod method) {
        return method == HttpMethod.POST || method == HttpMethod.PUT
                || method == HttpMethod.DELETE || method == HttpMethod.PATCH;
    }

    private void runAuth(RoutingContext ctx, AuthEndpoint action) {
        virtualThreads.execute(() -> {
            Optional<GatewayPrincipal> principal = identityResolver.resolve(ctx);
            if (principal.isEmpty()) {
                sendError(ctx, DavException.unauthorized("Authentication required (Bearer JWT or OIDC session)"));
                return;
            }
            ctx.put(WebDavAuthFilter.CTX_PRINCIPAL, principal.get());
            ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, principal.get().userId());
            executeSafely(ctx, () -> action.handle(ctx, principal.get()));
        }, () -> sendError(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached. Retry shortly.")));
    }

    private void runAuthWithBody(RoutingContext ctx, AuthJsonEndpoint action) {
        // Authenticate BEFORE buffering request body to prevent pre-auth memory DoS
        authenticateBeforeBody(ctx, principal -> readBody(ctx, buf -> {
            String raw = buf.toString(StandardCharsets.UTF_8).trim();
            JsonObject body;
            try {
                body = raw.isEmpty() ? new JsonObject() : new JsonObject(raw);
            } catch (Exception e) {
                sendError(ctx, DavException.badRequest("Invalid JSON payload: " + e.getMessage()));
                return;
            }
            virtualThreads.execute(
                    () -> executeSafely(ctx, () -> action.handle(ctx, principal, body)),
                    () -> sendError(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached. Retry shortly."))
            );
        }));
    }

    private void runAuthWithStreamedBody(RoutingContext ctx, AuthFileEndpoint action) {
        // Authenticate BEFORE streaming up to 500 MB to /tmp to prevent unauthenticated disk-fill DoS
        authenticateBeforeBody(ctx, principal -> uploadStreamer.streamToTempFile(
                ctx,
                "ecm-rest-put-",
                tempFile -> virtualThreads.execute(() -> {
                    try {
                        executeSafely(ctx, () -> action.handle(ctx, principal, tempFile));
                    } finally {
                        TempFileUploadStreamer.deleteQuietly(tempFile);
                    }
                }, () -> {
                    TempFileUploadStreamer.deleteQuietly(tempFile);
                    sendError(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached. Retry shortly."));
                }),
                err -> sendError(ctx, err instanceof DavException de
                        ? de
                        : DavException.internalError("Failed streaming upload body", err))
        ));
    }

    private void authenticateBeforeBody(RoutingContext ctx, Consumer<GatewayPrincipal> onAuthenticated) {
        Context reqContext = Vertx.currentContext();
        if (!ctx.request().isEnded()) {
            ctx.request().pause();
        }
        virtualThreads.execute(() -> {
            Optional<GatewayPrincipal> principal = identityResolver.resolve(ctx);
            Runnable resume = () -> {
                if (principal.isEmpty()) {
                    sendError(ctx, DavException.unauthorized("Authentication required (Bearer JWT or OIDC session)"));
                    return;
                }
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL, principal.get());
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, principal.get().userId());
                onAuthenticated.accept(principal.get());
            };
            if (reqContext != null) {
                reqContext.runOnContext(v -> resume.run());
            } else {
                ctx.vertx().runOnContext(v -> resume.run());
            }
        }, () -> {
            Runnable busy = () -> sendError(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached. Retry shortly."));
            if (reqContext != null) {
                reqContext.runOnContext(v -> busy.run());
            } else {
                ctx.vertx().runOnContext(v -> busy.run());
            }
        });
    }

    private void executeSafely(RoutingContext ctx, CheckedAction action) {
        try {
            action.run();
        } catch (DavException e) {
            sendError(ctx, e);
        } catch (IllegalArgumentException e) {
            sendError(ctx, DavException.badRequest(e.getMessage()));
        } catch (Exception e) {
            LOG.error("Unhandled REST API error on {} {}", ctx.request().method(), ctx.request().path(), e);
            sendError(ctx, DavException.internalError("Internal gateway error", e));
        }
    }

    private void readBody(RoutingContext ctx, Consumer<Buffer> onComplete) {
        if (ctx.request().isEnded()) {
            onComplete.accept(Buffer.buffer());
            return;
        }
        Buffer acc = Buffer.buffer();
        AtomicBoolean overflowed = new AtomicBoolean(false);
        ctx.request()
                .exceptionHandler(err -> sendError(ctx, DavException.badRequest("Failed reading request body: " + err.getMessage())))
                .handler(chunk -> {
                    if (overflowed.get()) {
                        return;
                    }
                    if (acc.length() + chunk.length() > MAX_JSON_BODY_BYTES) {
                        overflowed.set(true);
                        ctx.request().pause();
                        sendError(ctx, new DavException(413, "JSON payload exceeds limit of " + MAX_JSON_BODY_BYTES + " bytes"));
                        return;
                    }
                    acc.appendBuffer(chunk);
                })
                .endHandler(v -> {
                    if (!overflowed.get()) {
                        onComplete.accept(acc);
                    }
                })
                .resume();
    }

    static void sendJson(RoutingContext ctx, int status, JsonObject body) {
        if (ctx.response().ended()) {
            return;
        }
        if (ctx.response().headWritten()) {
            try {
                ctx.response().reset();
            } catch (Exception ignored) {
                var conn = ctx.request().connection();
                if (conn != null) {
                    conn.close();
                }
            }
            return;
        }
        byte[] bytes = body.encode().getBytes(StandardCharsets.UTF_8);
        var resp = ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "application/json; charset=utf-8")
                .putHeader("Cache-Control", "no-store");
        String acceptEncoding = ctx.request().getHeader("Accept-Encoding");
        if (bytes.length >= 512 && acceptEncoding != null && acceptEncoding.toLowerCase().contains("gzip")) {
            resp.headers().remove("Content-Encoding");
        } else {
            resp.putHeader("Content-Length", String.valueOf(bytes.length));
        }
        resp.end(Buffer.buffer(bytes));
    }

    static void sendError(RoutingContext ctx, DavException ex) {
        if (ctx.response().ended()) {
            return;
        }
        if (ctx.response().headWritten()) {
            try {
                ctx.response().reset();
            } catch (Exception ignored) {
                var conn = ctx.request().connection();
                if (conn != null) {
                    conn.close();
                }
            }
            return;
        }
        String safeError = ex.statusCode() >= 500
                ? "Internal gateway error"
                : (ex.getMessage() == null ? "Request failed" : ex.getMessage());
        JsonObject err = new JsonObject()
                .put("ok", false)
                .put("status", ex.statusCode())
                .put("error", safeError);
        if (ex.preconditionElement() != null) {
            err.put("code", ex.preconditionElement());
        }
        if (ex.statusCode() == 503) {
            ctx.response().putHeader("Retry-After", "2");
        }
        sendJson(ctx, ex.statusCode(), err);
    }

    @FunctionalInterface
    private interface CheckedAction {
        void run() throws Exception;
    }

    @FunctionalInterface
    interface AuthEndpoint {
        void handle(RoutingContext ctx, GatewayPrincipal principal) throws Exception;
    }

    @FunctionalInterface
    interface AuthJsonEndpoint {
        void handle(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) throws Exception;
    }

    @FunctionalInterface
    interface AuthFileEndpoint {
        void handle(RoutingContext ctx, GatewayPrincipal principal, Path tempFile) throws Exception;
    }
}
