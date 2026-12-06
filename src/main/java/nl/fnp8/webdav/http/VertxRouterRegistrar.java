package nl.fnp8.webdav.http;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.file.AsyncFile;
import io.vertx.core.file.OpenOptions;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.fnp8.webdav.audit.WebDavWireTapFilter;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.protocol.xml.DavErrorWriter;
import nl.fnp8.webdav.security.WebDavAuthFilter;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavPath;
import nl.fnp8.webdav.spi.DavPrincipal;
import nl.fnp8.webdav.spi.DavRepository;
import org.jboss.logging.Logger;

/**
 * Mounts the WebDAV wire-tap filter, auth filter, MS-WDVME headers, and all discovered
 * {@link WebDavMethodHandler} beans onto the Quarkus Vert.x {@link Router}.
 *
 * <p>All repository execution is dispatched off the Vert.x event loop onto Java 21 Virtual Threads
 * so blocking FileNet P8 {@code Jace.jar} SOAP calls never stall concurrent WebDAV clients.
 */
@ApplicationScoped
public class VertxRouterRegistrar {

    private static final Logger LOG = Logger.getLogger(VertxRouterRegistrar.class);

    private final ExecutorService virtualThreads = Executors.newVirtualThreadPerTaskExecutor();

    @Inject
    Vertx vertx;

    @Inject
    WebDavConfig config;

    @Inject
    WebDavWireTapFilter wireTapFilter;

    @Inject
    WebDavAuthFilter authFilter;

    @Inject
    WebDavMethodRegistry registry;

    @Inject
    ActiveRepositorySelector repositorySelector;

    void registerRoutes(@Observes Router router) {
        // 1. Wire-tap audit logger (order -1000) — skips Quarkus internal /q/* routes
        router.route("/*").order(-1000).handler(ctx -> {
            if (isQuarkusInternalRoute(ctx)) {
                ctx.next();
                return;
            }
            wireTapFilter.handle(ctx);
        });

        // 2. Authentication filter (order -900)
        router.route("/*").order(-900).handler(ctx -> {
            if (isQuarkusInternalRoute(ctx)) {
                ctx.next();
                return;
            }
            authFilter.handle(ctx);
        });

        // 3. MS-WDVME compatibility header (order -800)
        // Advertise MS-Author-Via: DAV (standard Windows Explorer / Office WebDAV),
        // without X-MSDAVEXT: 1 so Windows uses standard RFC 4918 instead of proprietary multipart/MSDAVEXTPrefixEncoded.
        router.route("/*").order(-800).handler(ctx -> {
            if (isQuarkusInternalRoute(ctx)) {
                ctx.next();
                return;
            }
            if (config.msWdvmeEnabled()) {
                ctx.response().putHeader("MS-Author-Via", "DAV");
            }
            ctx.next();
        });

        // 4. Register every discovered RFC method handler dynamically
        for (WebDavMethodHandler handler : registry.allHandlers()) {
            router.route(handler.method(), "/*").order(100).handler(ctx -> {
                if (isQuarkusInternalRoute(ctx)) {
                    ctx.next();
                    return;
                }
                dispatch(ctx, handler);
            });
        }

        LOG.infof("WebDAV Vert.x Router initialized (backend=%s, auth=%s, versioning=%s, msWdvme=%s)",
                config.backend(), config.authMode(), config.versioningPolicy(), config.msWdvmeEnabled());
    }

    private void dispatch(RoutingContext ctx, WebDavMethodHandler handler) {
        if (!requestMayHaveBody(ctx)) {
            runOnVirtualThread(ctx, handler, Buffer.buffer(), null);
            return;
        }

        if (handler.streamsRequestBody()) {
            streamRequestToTempFileThenRun(ctx, handler);
            return;
        }

        Buffer acc = Buffer.buffer();
        ctx.request()
                .exceptionHandler(err -> sendError(ctx, DavException.internalError("Failed to read request body", err)))
                .handler(acc::appendBuffer)
                .endHandler(v -> {
                    if (acc.length() > 0) {
                        wireTapFilter.recordRequestXml(ctx, acc.toString(StandardCharsets.UTF_8));
                    }
                    runOnVirtualThread(ctx, handler, acc, null);
                })
                .resume();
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

    private void streamRequestToTempFileThenRun(RoutingContext ctx, WebDavMethodHandler handler) {
        ctx.request().pause();
        Path tempFile;
        try {
            tempFile = Files.createTempFile("fnp8-webdav-put-", ".tmp");
        } catch (IOException e) {
            ctx.request().resume();
            sendError(ctx, DavException.internalError("Failed to create temp file for upload", e));
            return;
        }

        vertx.fileSystem().open(tempFile.toString(), new OpenOptions().setWrite(true).setCreate(true).setTruncateExisting(true))
                .onSuccess(asyncFile -> pipeToFile(ctx, handler, tempFile, asyncFile))
                .onFailure(err -> {
                    deleteQuietly(tempFile);
                    ctx.request().resume();
                    sendError(ctx, DavException.internalError("Failed to open temp file for upload", err));
                });
    }

    private void pipeToFile(RoutingContext ctx, WebDavMethodHandler handler, Path tempFile, AsyncFile asyncFile) {
        ctx.request().pipeTo(asyncFile)
                .onSuccess(v -> runOnVirtualThread(ctx, handler, null, tempFile))
                .onFailure(err -> {
                    deleteQuietly(tempFile);
                    sendError(ctx, DavException.internalError("Failed while streaming request body", err));
                });
    }

    private void runOnVirtualThread(
            RoutingContext ctx,
            WebDavMethodHandler handler,
            Buffer bufferedBody,
            Path streamedBodyFile
    ) {
        virtualThreads.execute(() -> {
            try {
                DavRepository repo = repositorySelector.active();
                if (handler.isWriteOperation() && repo.isReadOnly()) {
                    throw DavException.forbidden(
                            "Write operation " + handler.method().name()
                                    + " is blocked because backend '" + repo.backendName() + "' is read-only"
                    );
                }

                DavPath path = DavPath.fromEncodedUriPath(ctx.request().path());
                DavPrincipal principal = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL);
                if (principal == null) {
                    principal = DavPrincipal.serviceAccount("service-account");
                }

                DavContext davContext = new DavContext(
                        ctx, path, principal, repo, config, wireTapFilter, bufferedBody, streamedBodyFile
                );
                handler.handle(davContext);
            } catch (DavException e) {
                sendError(ctx, e);
            } catch (Exception e) {
                LOG.errorf(e, "Unhandled error processing %s %s", ctx.request().method(), ctx.request().uri());
                sendError(ctx, DavException.internalError(e.getMessage(), e));
            } finally {
                if (streamedBodyFile != null) {
                    deleteQuietly(streamedBodyFile);
                }
            }
        });
    }

    private void sendError(RoutingContext ctx, DavException ex) {
        if (ctx.response().ended()) {
            return;
        }
        wireTapFilter.recordError(ctx, ex.getMessage());
        if (ex.preconditionElement() != null && !ex.preconditionElement().isBlank()) {
            String xml = DavErrorWriter.writePreconditionError(ex.preconditionElement());
            wireTapFilter.recordResponseXml(ctx, xml);
            byte[] bytes = xml.getBytes(StandardCharsets.UTF_8);
            ctx.response()
                    .setStatusCode(ex.statusCode())
                    .putHeader("Content-Type", "application/xml; charset=utf-8")
                    .putHeader("Content-Length", String.valueOf(bytes.length))
                    .end(Buffer.buffer(bytes));
            return;
        }
        String message = ex.getMessage() == null ? "" : ex.getMessage();
        ctx.response()
                .setStatusCode(ex.statusCode())
                .putHeader("Content-Type", "text/plain; charset=utf-8")
                .end(message);
    }

    private static boolean isQuarkusInternalRoute(RoutingContext ctx) {
        String p = ctx.request().path();
        return p != null && ("/q".equals(p) || p.startsWith("/q/")
                || "/wopi".equals(p) || p.startsWith("/wopi/"));
    }

    private static void deleteQuietly(Path path) {
        try {
            Files.deleteIfExists(path);
        } catch (IOException ignore) {
        }
    }

    @PreDestroy
    void shutdown() {
        virtualThreads.shutdown();
    }
}
