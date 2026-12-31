package nl.ecm.gateway.protocol.webdav;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import io.vertx.core.Context;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.core.upload.ChunkedUploadStore;
import nl.ecm.gateway.observability.GatewayWireTapFilter;
import nl.ecm.gateway.protocol.http.TempFileUploadStreamer;
import nl.ecm.gateway.protocol.webdav.xml.DavErrorWriter;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import nl.ecm.gateway.security.WebDavRbacEnforcer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Mounts the WebDAV wire-tap filter, auth filter, MS-WDVME headers, and all discovered
 * {@link WebDavMethodHandler} beans onto the Quarkus Vert.x {@link Router}.
 */
@ApplicationScoped
public class WebDavRouterRegistrar {

    private static final Logger LOG = LoggerFactory.getLogger(WebDavRouterRegistrar.class);

    @Inject
    GatewayConfig config;

    @Inject
    GatewayWireTapFilter wireTapFilter;

    @Inject
    WebDavAuthFilter authFilter;

    @Inject
    WebDavMethodRegistry registry;

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    VirtualThreadExecutor virtualThreads;

    @Inject
    TempFileUploadStreamer uploadStreamer;

    @Inject
    SecurityAlertEmitter alertEmitter;

    @Inject
    WebDavRbacEnforcer rbacEnforcer;

    @Inject
    WebDavChunkedUploadHandler chunkedUploadHandler;

    void registerRoutes(@Observes Router router) {
        router.route("/*").order(-1000).handler(ctx -> {
            if (isNonWebDavRoute(ctx)) {
                ctx.next();
                return;
            }
            wireTapFilter.handleWebDav(ctx);
        });

        router.route("/*").order(-900).handler(ctx -> {
            if (isNonWebDavRoute(ctx)) {
                ctx.next();
                return;
            }
            authFilter.handle(ctx);
        });

        router.route("/*").order(-800).handler(ctx -> {
            if (isNonWebDavRoute(ctx)) {
                ctx.next();
                return;
            }
            if (config.webdav().msWdvmeEnabled()) {
                ctx.response().putHeader("MS-Author-Via", "DAV");
            }
            ctx.next();
        });

        for (WebDavMethodHandler handler : registry.allHandlers()) {
            router.route(handler.method(), "/*").order(100).handler(ctx -> {
                if (isNonWebDavRoute(ctx)) {
                    ctx.next();
                    return;
                }
                dispatch(ctx, handler);
            });
        }

        LOG.info("WebDAV Router initialized (backend={}, auth={}, versioning={}, msWdvme={})",
                config.backend(), config.webdav().authMode(), config.versioning().policy(), config.webdav().msWdvmeEnabled());
    }

    private void dispatch(RoutingContext ctx, WebDavMethodHandler handler) {
        if (!requestMayHaveBody(ctx)) {
            runOnVirtualThread(ctx, handler, Buffer.buffer(), null);
            return;
        }
        if (handler.streamsRequestBody()) {
            boolean staging = chunkedUploadHandler.isStagingPath(ctx.request().path());
            if (staging) {
                dispatchDirectChunkStaging(ctx, handler);
            } else {
                uploadStreamer.streamToTempFile(
                        ctx,
                        "ecm-webdav-put-",
                        tempFile -> runOnVirtualThread(ctx, handler, null, tempFile, null),
                        err -> sendError(ctx, err instanceof DavException de
                                ? de
                                : DavException.internalError("Failed streaming request body", err))
                );
            }
            return;
        }

        int maxXmlBytes = Math.max(4096, config.security().maxXmlBodyBytes());
        Buffer acc = Buffer.buffer();
        AtomicBoolean overflowed = new AtomicBoolean(false);
        ctx.request()
                .exceptionHandler(err -> sendError(ctx, DavException.internalError("Failed to read request body", err)))
                .handler(chunk -> {
                    if (overflowed.get()) {
                        return;
                    }
                    if (acc.length() + chunk.length() > maxXmlBytes) {
                        overflowed.set(true);
                        ctx.request().pause();
                        alertEmitter.emit(
                                SecurityAlertEmitter.AlertType.XML_BODY_TOO_LARGE,
                                SecurityAlertEmitter.Severity.MEDIUM,
                                ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP),
                                ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                                ctx.request().method().name(),
                                ctx.request().path(),
                                "WebDAV XML body exceeded maxXmlBodyBytes=" + maxXmlBytes
                        );
                        sendError(ctx, new DavException(413, "XML request body exceeds limit of " + maxXmlBytes + " bytes"));
                        return;
                    }
                    acc.appendBuffer(chunk);
                })
                .endHandler(v -> {
                    if (overflowed.get()) {
                        return;
                    }
                    if (acc.length() > 0) {
                        wireTapFilter.recordRequestXml(ctx, acc.toString(StandardCharsets.UTF_8));
                    }
                    runOnVirtualThread(ctx, handler, acc, null);
                })
                .resume();
    }

    private void dispatchDirectChunkStaging(RoutingContext ctx, WebDavMethodHandler handler) {
        Context reqContext = Vertx.currentContext();
        if (!ctx.request().isEnded()) {
            ctx.request().pause();
        }
        long declaredLength = parseDeclaredContentLength(ctx.request().getHeader("Content-Length"));
        virtualThreads.execute(() -> {
            Optional<ChunkedUploadStore.PreparedChunkPart> prepared;
            try {
                FilteringDavRepository repo = repositoryRegistry.active();
                if (handler.isWriteOperation() && repo.isReadOnly()) {
                    throw DavException.forbidden(
                            "Write operation " + handler.method().name()
                                    + " is blocked because backend '" + repo.backendName() + "' is read-only"
                    );
                }
                DavPath path = DavPath.fromEncodedUriPath(ctx.request().path());
                GatewayPrincipal principal = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL);
                prepared = chunkedUploadHandler.tryPrepareDirectChunkPart(path, principal, declaredLength);
            } catch (DavException de) {
                runOnContext(reqContext, ctx, () -> {
                    emitSecurityAlertIfRelevant(ctx, de);
                    sendError(ctx, de);
                });
                return;
            } catch (Exception e) {
                LOG.error("Failed preparing direct chunk staging for {}", ctx.request().uri(), e);
                runOnContext(reqContext, ctx, () -> sendError(ctx,
                        DavException.internalError("Failed preparing chunk upload", e)));
                return;
            }

            runOnContext(reqContext, ctx, () -> {
                if (prepared.isPresent()) {
                    ChunkedUploadStore.PreparedChunkPart part = prepared.get();
                    uploadStreamer.streamToPathWithSha256(
                            ctx,
                            part.partFile(),
                            part.maxAllowedBytes(),
                            streamed -> runOnVirtualThread(ctx, handler, null, null, streamed),
                            err -> sendError(ctx, err instanceof DavException de
                                    ? de
                                    : DavException.internalError("Failed streaming chunk upload body", err))
                    );
                } else {
                    uploadStreamer.streamToTempFile(
                            ctx,
                            "ecm-webdav-chunk-",
                            chunkedUploadHandler.maxChunkBytes(),
                            tempFile -> runOnVirtualThread(ctx, handler, null, tempFile, null),
                            err -> sendError(ctx, err instanceof DavException de
                                    ? de
                                    : DavException.internalError("Failed streaming chunk upload body", err))
                    );
                }
            });
        }, () -> runOnContext(reqContext, ctx, () -> sendError(ctx,
                new DavException(503, "Gateway busy: backend concurrency limit reached. Retry shortly."))));
    }

    private static void runOnContext(Context reqContext, RoutingContext ctx, Runnable task) {
        if (reqContext != null) {
            reqContext.runOnContext(v -> task.run());
        } else {
            ctx.vertx().runOnContext(v -> task.run());
        }
    }

    private static long parseDeclaredContentLength(String raw) {
        if (raw == null || raw.isBlank()) {
            return -1L;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            return -1L;
        }
    }

    private void runOnVirtualThread(
            RoutingContext ctx,
            WebDavMethodHandler handler,
            Buffer bufferedBody,
            Path streamedBodyFile
    ) {
        runOnVirtualThread(ctx, handler, bufferedBody, streamedBodyFile, null);
    }

    private void runOnVirtualThread(
            RoutingContext ctx,
            WebDavMethodHandler handler,
            Buffer bufferedBody,
            Path streamedBodyFile,
            TempFileUploadStreamer.StreamedFile directStagedChunk
    ) {
        virtualThreads.execute(() -> {
            try {
                FilteringDavRepository repo = repositoryRegistry.active();
                if (handler.isWriteOperation() && repo.isReadOnly()) {
                    throw DavException.forbidden(
                            "Write operation " + handler.method().name()
                                    + " is blocked because backend '" + repo.backendName() + "' is read-only"
                    );
                }
                DavPath path = DavPath.fromEncodedUriPath(ctx.request().path());
                GatewayPrincipal principal = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL);
                if (principal == null) {
                    throw DavException.unauthorized("Authentication required");
                }
                if (chunkedUploadHandler.isStagingPath(path)) {
                    DavContext davContext = new DavContext(
                            ctx, path, principal, repo, config, wireTapFilter,
                            bufferedBody, streamedBodyFile, directStagedChunk
                    );
                    chunkedUploadHandler.handle(davContext);
                    return;
                }
                rbacEnforcer.enforce(handler.method(), principal, path, repo);
                DavContext davContext = new DavContext(
                        ctx, path, principal, repo, config, wireTapFilter, bufferedBody, streamedBodyFile
                );
                handler.handle(davContext);
            } catch (DavException e) {
                emitSecurityAlertIfRelevant(ctx, e);
                sendError(ctx, e);
            } catch (Exception e) {
                LOG.error("Unhandled error processing {} {}", ctx.request().method(), ctx.request().uri(), e);
                sendError(ctx, DavException.internalError("Internal gateway error", e));
            } finally {
                TempFileUploadStreamer.deleteQuietly(streamedBodyFile);
                if (directStagedChunk != null) {
                    TempFileUploadStreamer.deleteQuietly(directStagedChunk.path());
                }
            }
        }, () -> {
            TempFileUploadStreamer.deleteQuietly(streamedBodyFile);
            if (directStagedChunk != null) {
                TempFileUploadStreamer.deleteQuietly(directStagedChunk.path());
            }
            sendError(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached. Retry shortly."));
        });
    }

    private void emitSecurityAlertIfRelevant(RoutingContext ctx, DavException ex) {
        String msg = ex.getMessage() == null ? "" : ex.getMessage();
        String ip = ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP);
        String user = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME);
        String method = ctx.request().method().name();
        String path = ctx.request().path();

        if (msg.contains("Path traversal")) {
            alertEmitter.emit(SecurityAlertEmitter.AlertType.PATH_TRAVERSAL_ATTEMPT,
                    SecurityAlertEmitter.Severity.HIGH, ip, user, method, path, msg);
        } else if (msg.contains("URL fragment")) {
            alertEmitter.emit(SecurityAlertEmitter.AlertType.URL_FRAGMENT_REJECTED,
                    SecurityAlertEmitter.Severity.MEDIUM, ip, user, method, path, msg);
        } else if (msg.contains("Cross-origin Destination")) {
            alertEmitter.emit(SecurityAlertEmitter.AlertType.CROSS_ORIGIN_DESTINATION_BLOCKED,
                    SecurityAlertEmitter.Severity.HIGH, ip, user, method, path, msg);
        }
    }

    private void sendError(RoutingContext ctx, DavException ex) {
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
        if (ex.statusCode() == 503) {
            ctx.response().putHeader("Retry-After", "2");
        }
        wireTapFilter.recordError(ctx, ex.getMessage());
        if (ex.preconditionElement() != null && !ex.preconditionElement().isBlank()) {
            String xml = DavErrorWriter.writePreconditionError(ex.preconditionElement(), ex.getMessage());
            wireTapFilter.recordResponseXml(ctx, xml);
            byte[] bytes = xml.getBytes(StandardCharsets.UTF_8);
            var response = ctx.response()
                    .setStatusCode(ex.statusCode())
                    .putHeader("Content-Type", "application/xml; charset=utf-8")
                    .putHeader("Content-Length", String.valueOf(bytes.length));
            if (ex.statusCode() == 403 && ex.getMessage() != null && !ex.getMessage().isBlank()) {
                response.putHeader("X-ECM-Deny-Reason", sanitizeHeader(ex.getMessage()));
            }
            response.end(Buffer.buffer(bytes));
            return;
        }
        String message = ex.statusCode() >= 500
                ? "Internal gateway error"
                : (ex.getMessage() == null ? "" : ex.getMessage());
        var response = ctx.response()
                .setStatusCode(ex.statusCode())
                .putHeader("Content-Type", "text/plain; charset=utf-8");
        if (ex.statusCode() == 403 && !message.isBlank()) {
            response.putHeader("X-ECM-Deny-Reason", sanitizeHeader(message));
        }
        response.end(message);
    }

    private static String sanitizeHeader(String raw) {
        return raw.replaceAll("[\\r\\n]+", " ").replaceAll("[^\\x20-\\x7E]", "?");
    }

    private static boolean requestMayHaveBody(RoutingContext ctx) {
        if (ctx.request().isEnded()) {
            return false;
        }
        String transferEncoding = ctx.request().getHeader("Transfer-Encoding");
        if (transferEncoding != null && !transferEncoding.isBlank()) {
            return true;
        }
        String contentLength = ctx.request().getHeader("Content-Length");
        if (contentLength == null || contentLength.isBlank()) {
            return false;
        }
        try {
            return Long.parseLong(contentLength.trim()) > 0L;
        } catch (NumberFormatException e) {
            return true;
        }
    }

    private static boolean isNonWebDavRoute(RoutingContext ctx) {
        String p = ctx.request().path();
        return p != null && ("/q".equals(p) || p.startsWith("/q/")
                || "/wopi".equals(p) || p.startsWith("/wopi/")
                || "/api".equals(p) || p.startsWith("/api/")
                || "/graph".equals(p) || p.startsWith("/graph/")
                || "/_api".equals(p) || p.startsWith("/_api/")
                || (p.startsWith("/sites/") && p.contains("/_api")));
    }
}
