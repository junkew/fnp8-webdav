package nl.ecm.gateway.protocol.rest;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.observability.GatewayMetrics;
import nl.ecm.gateway.protocol.http.TempFileUploadStreamer;
import nl.ecm.gateway.protocol.wopi.WopiIdentityResolver;
import nl.ecm.gateway.security.WebDavAuthFilter;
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

    @Inject
    GatewayConfig config;

    @Inject
    WopiIdentityResolver identityResolver;

    @Inject
    VirtualThreadExecutor virtualThreads;

    @Inject
    TempFileUploadStreamer uploadStreamer;

    @Inject
    GatewayMetrics metrics;

    @Inject
    RestContentApiHandler contentApi;

    @Inject
    RestRbacAdminApiHandler rbacApi;

    void registerRoutes(@Observes Router router) {
        router.route("/api/v1/*").order(-700).handler(this::applyCorsAndHeaders);

        // Public OpenAPI 3.0.3 schema for TypeScript / client codegen
        router.get("/api/v1/openapi.json").order(10).handler(ctx ->
                sendJson(ctx, 200, OpenApiSpecGenerator.buildSpec(config)));

        // Gateway info & caller identity
        router.get("/api/v1/info").order(10).handler(ctx -> runAuth(ctx, contentApi::info));
        router.get("/api/v1/auth/webdav-token").order(10).handler(ctx -> runAuth(ctx, contentApi::webdavToken));

        // Content & Structure (REST/JSON counterpart of WebDAV)
        router.get("/api/v1/search").order(10).handler(ctx -> runAuth(ctx, contentApi::search));
        router.post("/api/v1/search/reindex").order(10).handler(ctx -> runAuth(ctx, contentApi::reindexOpenSearch));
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
        router.get("/api/v1/admin/context").order(10).handler(ctx -> runAuth(ctx, rbacApi::getAdminContext));
        router.get("/api/v1/capabilities").order(10).handler(ctx -> runAuth(ctx, rbacApi::listCapabilities));
        router.get("/api/v1/directory/groups").order(10).handler(ctx -> runAuth(ctx, rbacApi::listDirectoryGroups));
        router.get("/api/v1/directory/users").order(10).handler(ctx -> runAuth(ctx, rbacApi::listDirectoryUsers));
        router.get("/api/v1/directory/users/groups").order(10).handler(ctx -> runAuth(ctx, rbacApi::resolveDirectoryUserGroups));
        router.get("/api/v1/scopes").order(10).handler(ctx -> runAuth(ctx, rbacApi::listScopes));
        router.put("/api/v1/scopes/:scopeId").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::saveScope));
        router.delete("/api/v1/scopes/:scopeId").order(10).handler(ctx -> runAuth(ctx, rbacApi::deleteScope));
        router.get("/api/v1/roles").order(10).handler(ctx -> runAuth(ctx, rbacApi::listRoles));
        router.put("/api/v1/roles/:roleId").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::saveRole));
        router.delete("/api/v1/roles/:roleId").order(10).handler(ctx -> runAuth(ctx, rbacApi::deleteRole));
        router.post("/api/v1/roles/reset").order(10).handler(ctx -> runAuth(ctx, rbacApi::resetRoles));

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
        router.get("/api/v1/favorites").order(10).handler(ctx -> runAuth(ctx, rbacApi::listFavorites));
        router.post("/api/v1/favorites").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::saveFavorite));
        router.delete("/api/v1/favorites").order(10).handler(ctx -> runAuth(ctx, rbacApi::removeFavorite));

        router.get("/api/v1/subscriptions").order(10).handler(ctx -> runAuth(ctx, rbacApi::listSubscriptions));
        router.post("/api/v1/subscriptions").order(10).handler(ctx -> runAuthWithBody(ctx, rbacApi::saveSubscription));
        router.delete("/api/v1/subscriptions").order(10).handler(ctx -> runAuth(ctx, rbacApi::removeSubscription));

        LOG.info("REST/JSON v1 API initialized (/api/v1/*, stateBackend={}, rbacEnforce={})",
                config.state().backend(), config.rbac().enforce());
    }

    private void applyCorsAndHeaders(RoutingContext ctx) {
        long startNanos = System.nanoTime();
        ctx.addBodyEndHandler(v -> metrics.recordRequest(
                "REST",
                ctx.request().method().name(),
                ctx.response().getStatusCode(),
                (System.nanoTime() - startNanos) / 1_000_000L
        ));
        String origin = ctx.request().getHeader("Origin");
        if (origin != null && ALLOWED_DEV_ORIGINS.contains(origin.trim())) {
            ctx.response()
                    .putHeader("Access-Control-Allow-Origin", origin.trim())
                    .putHeader("Vary", "Origin")
                    .putHeader("Access-Control-Allow-Credentials", "true")
                    .putHeader("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
                    .putHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Wopi-Dev-User");
        }
        if (ctx.request().method() == HttpMethod.OPTIONS) {
            ctx.response().setStatusCode(204).end();
            return;
        }
        ctx.next();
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
            try {
                action.handle(ctx, principal.get());
            } catch (DavException e) {
                sendError(ctx, e);
            } catch (IllegalArgumentException e) {
                sendError(ctx, DavException.badRequest(e.getMessage()));
            } catch (Exception e) {
                LOG.error("Unhandled REST API error on {} {}", ctx.request().method(), ctx.request().path(), e);
                sendError(ctx, DavException.internalError(e.getMessage(), e));
            }
        }, () -> sendError(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached. Retry shortly.")));
    }

    private void runAuthWithBody(RoutingContext ctx, AuthJsonEndpoint action) {
        readBody(ctx, buf -> {
            String raw = buf.toString(StandardCharsets.UTF_8).trim();
            JsonObject body;
            try {
                body = raw.isEmpty() ? new JsonObject() : new JsonObject(raw);
            } catch (Exception e) {
                sendError(ctx, DavException.badRequest("Invalid JSON payload: " + e.getMessage()));
                return;
            }
            runAuth(ctx, (c, p) -> action.handle(c, p, body));
        });
    }

    private void runAuthWithStreamedBody(RoutingContext ctx, AuthFileEndpoint action) {
        uploadStreamer.streamToTempFile(
                ctx,
                "ecm-rest-put-",
                tempFile -> runAuth(ctx, (c, p) -> {
                    try {
                        action.handle(c, p, tempFile);
                    } finally {
                        try {
                            Files.deleteIfExists(tempFile);
                        } catch (Exception ignored) {
                        }
                    }
                }),
                err -> sendError(ctx, DavException.internalError("Failed streaming upload body", err))
        );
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
        JsonObject err = new JsonObject()
                .put("ok", false)
                .put("status", ex.statusCode())
                .put("error", ex.getMessage() == null ? "Request failed" : ex.getMessage());
        if (ex.preconditionElement() != null) {
            err.put("code", ex.preconditionElement());
        }
        if (ex.statusCode() == 503 && !ctx.response().ended()) {
            ctx.response().putHeader("Retry-After", "2");
        }
        sendJson(ctx, ex.statusCode(), err);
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
