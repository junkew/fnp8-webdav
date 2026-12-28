package nl.ecm.gateway.protocol.odata;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.observability.GatewayMetrics;
import nl.ecm.gateway.observability.GatewayWireTapFilter;
import nl.ecm.gateway.protocol.http.HttpStreamUtil;
import nl.ecm.gateway.protocol.http.TempFileUploadStreamer;
import nl.ecm.gateway.protocol.wopi.WopiIdentityResolver;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Shared authentication, virtual-thread bulkhead execution, JSON/streamed body handling, RBAC
 * enforcement, and DLP-protected binary streaming used by both {@link GraphODataRouterRegistrar}
 * and {@link SharePointCompatRouterRegistrar}.
 */
@ApplicationScoped
public class ODataRequestDispatcher {

    private static final Logger LOG = LoggerFactory.getLogger(ODataRequestDispatcher.class);
    private static final int MAX_JSON_BODY_BYTES = 2 * 1024 * 1024;

    private final GatewayConfig config;
    private final WopiIdentityResolver identityResolver;
    private final VirtualThreadExecutor virtualThreads;
    private final TempFileUploadStreamer uploadStreamer;
    private final GatewayWireTapFilter wireTapFilter;
    private final EffectivePermissionEvaluator permissionEvaluator;
    private final ContentDownloadRateLimiter downloadRateLimiter;
    private final GatewayMetrics metrics;

    @Inject
    public ODataRequestDispatcher(
            GatewayConfig config,
            WopiIdentityResolver identityResolver,
            VirtualThreadExecutor virtualThreads,
            TempFileUploadStreamer uploadStreamer,
            GatewayWireTapFilter wireTapFilter,
            EffectivePermissionEvaluator permissionEvaluator,
            ContentDownloadRateLimiter downloadRateLimiter,
            GatewayMetrics metrics
    ) {
        this.config = config;
        this.identityResolver = identityResolver;
        this.virtualThreads = virtualThreads;
        this.uploadStreamer = uploadStreamer;
        this.wireTapFilter = wireTapFilter;
        this.permissionEvaluator = permissionEvaluator;
        this.downloadRateLimiter = downloadRateLimiter;
        this.metrics = metrics;
    }

    @FunctionalInterface
    public interface AuthHandler {
        void handle(RoutingContext ctx, GatewayPrincipal principal) throws Exception;
    }

    @FunctionalInterface
    public interface AuthJsonHandler {
        void handle(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) throws Exception;
    }

    @FunctionalInterface
    public interface AuthStreamHandler {
        void handle(RoutingContext ctx, GatewayPrincipal principal, Path tempFile) throws Exception;
    }

    public void runAuth(RoutingContext ctx, AuthHandler handler, BiConsumer<RoutingContext, DavException> errorSender) {
        long startNs = System.nanoTime();
        virtualThreads.execute(() -> {
            try {
                GatewayPrincipal principal = authenticateOrThrow(ctx);
                handler.handle(ctx, principal);
                wireTapFilter.logRestExchange(ctx, (System.nanoTime() - startNs) / 1_000_000L);
            } catch (DavException e) {
                wireTapFilter.recordError(ctx, e.getMessage());
                errorSender.accept(ctx, e);
                wireTapFilter.logRestExchange(ctx, (System.nanoTime() - startNs) / 1_000_000L);
            } catch (Exception e) {
                LOG.error("OData error on {} {}", ctx.request().method(), ctx.request().path(), e);
                wireTapFilter.recordError(ctx, e.getMessage());
                errorSender.accept(ctx, DavException.internalError("Internal gateway error", e));
                wireTapFilter.logRestExchange(ctx, (System.nanoTime() - startNs) / 1_000_000L);
            }
        }, () -> errorSender.accept(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached.")));
    }

    public void runAuthWithJson(
            RoutingContext ctx,
            AuthJsonHandler handler,
            BiConsumer<RoutingContext, DavException> errorSender
    ) {
        Buffer acc = Buffer.buffer();
        AtomicBoolean overflowed = new AtomicBoolean(false);
        ctx.request()
                .exceptionHandler(err -> errorSender.accept(ctx, DavException.internalError("Failed reading request body", err)))
                .handler(chunk -> {
                    if (overflowed.get()) {
                        return;
                    }
                    if (acc.length() + chunk.length() > MAX_JSON_BODY_BYTES) {
                        overflowed.set(true);
                        ctx.request().pause();
                        errorSender.accept(ctx, new DavException(413, "JSON payload exceeds maximum size"));
                        return;
                    }
                    acc.appendBuffer(chunk);
                })
                .endHandler(v -> {
                    if (overflowed.get()) {
                        return;
                    }
                    JsonObject body;
                    try {
                        String raw = acc.toString(StandardCharsets.UTF_8).trim();
                        body = raw.isEmpty() ? new JsonObject() : new JsonObject(raw);
                    } catch (Exception e) {
                        errorSender.accept(ctx, DavException.badRequest("Invalid JSON payload"));
                        return;
                    }
                    runAuth(ctx, (c, p) -> handler.handle(c, p, body), errorSender);
                })
                .resume();
    }

    public void runAuthWithStream(
            RoutingContext ctx,
            String tempPrefix,
            AuthStreamHandler handler,
            BiConsumer<RoutingContext, DavException> errorSender
    ) {
        uploadStreamer.streamToTempFile(
                ctx,
                tempPrefix,
                tempFile -> {
                    long startNs = System.nanoTime();
                    virtualThreads.execute(() -> {
                        try {
                            GatewayPrincipal principal = authenticateOrThrow(ctx);
                            handler.handle(ctx, principal, tempFile);
                            wireTapFilter.logRestExchange(ctx, (System.nanoTime() - startNs) / 1_000_000L);
                        } catch (DavException e) {
                            wireTapFilter.recordError(ctx, e.getMessage());
                            errorSender.accept(ctx, e);
                            wireTapFilter.logRestExchange(ctx, (System.nanoTime() - startNs) / 1_000_000L);
                        } catch (Exception e) {
                            LOG.error("OData stream error on {} {}", ctx.request().method(), ctx.request().path(), e);
                            wireTapFilter.recordError(ctx, e.getMessage());
                            errorSender.accept(ctx, DavException.internalError("Internal gateway error", e));
                            wireTapFilter.logRestExchange(ctx, (System.nanoTime() - startNs) / 1_000_000L);
                        } finally {
                            TempFileUploadStreamer.deleteQuietly(tempFile);
                        }
                    }, () -> {
                        TempFileUploadStreamer.deleteQuietly(tempFile);
                        errorSender.accept(ctx, new DavException(503, "Gateway busy: backend concurrency limit reached."));
                    });
                },
                err -> errorSender.accept(ctx, err instanceof DavException de
                        ? de
                        : DavException.internalError("Failed streaming upload", err))
        );
    }

    public boolean isAllowed(EffectivePermissions perms, EcmCapability cap, boolean isCollection) {
        if (!config.rbac().enforce()) {
            return true;
        }
        if (!perms.aclConfiguredOnHierarchy() && !config.rbac().denyByDefault()) {
            return true;
        }
        return perms.allows(cap, isCollection);
    }

    public void enforceRbac(EffectivePermissions perms, EcmCapability cap, boolean isCollection) {
        if (!isAllowed(perms, cap, isCollection)) {
            throw DavException.forbidden("Insufficient ECM permissions (" + cap.name() + ") on " + perms.path());
        }
    }

    public void enforceMaxFileSize(
            FilteringDavRepository repo,
            GatewayPrincipal principal,
            DavPath parentFolder,
            long length
    ) {
        FolderWritePolicy policy = repo.find(principal, parentFolder)
                .map(FolderWritePolicy::fromNode)
                .orElse(FolderWritePolicy.UNRESTRICTED);
        if (policy.maxFileSizeMb() > 0 && length > policy.maxFileSizeMb() * 1024L * 1024L) {
            throw new DavException(413, "File exceeds maximum allowed size of "
                    + policy.maxFileSizeMb() + " MB for folder '" + parentFolder.value() + "'");
        }
    }

    public void streamProtectedDownload(
            RoutingContext ctx,
            GatewayPrincipal principal,
            FilteringDavRepository repo,
            DavNode node,
            String metricChannel
    ) throws Exception {
        if (node.isCollection()) {
            throw DavException.badRequest("Cannot download binary content of a folder: " + node.path());
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        enforceRbac(perms, EcmCapability.CONTENT_READ, false);
        enforceRbac(perms, EcmCapability.CONTENT_DOWNLOAD, false);

        FolderWritePolicy parentPolicy = repo.find(principal, node.path().parent())
                .map(FolderWritePolicy::fromNode)
                .orElse(FolderWritePolicy.UNRESTRICTED);
        if (parentPolicy.blockDownload()) {
            throw DavException.forbidden(parentPolicy.reason().isEmpty()
                    ? "Download blocked by DLP policy on folder '" + node.path().parent().value() + "'"
                    : parentPolicy.reason());
        }
        downloadRateLimiter.enforce(ctx, principal, node.path());

        try (DavContentStream stream = repo.openContent(principal, node.path());
             InputStream in = stream.stream()) {
            var res = ctx.response()
                    .setStatusCode(200)
                    .putHeader("Content-Type", stream.contentType())
                    .putHeader("ETag", stream.etag())
                    .putHeader("X-Content-Type-Options", "nosniff");
            HttpStreamUtil.applyActiveContentSandboxHeaders(res, stream.contentType(), node.displayName());
            if (stream.contentLength() >= 0) {
                res.putHeader("Content-Length", String.valueOf(stream.contentLength()));
            } else {
                res.setChunked(true);
            }
            long written = HttpStreamUtil.streamWithBackpressure(in, res, Long.MAX_VALUE);
            metrics.recordDownloadBytes(metricChannel, written);
            res.end();
        }
    }

    public String resolveBaseUrl(RoutingContext ctx) {
        String scheme = ctx.request().scheme() == null ? "https" : ctx.request().scheme();
        if (config.security().trustForwardedHeaders()) {
            String proto = ctx.request().getHeader("X-Forwarded-Proto");
            if (proto != null && !proto.isBlank()) {
                scheme = proto.split(",")[0].trim();
            }
        }
        String host = ctx.request().authority() != null ? ctx.request().authority().toString() : "localhost:8443";
        return scheme + "://" + host;
    }

    private GatewayPrincipal authenticateOrThrow(RoutingContext ctx) {
        GatewayPrincipal principal = identityResolver.resolve(ctx)
                .orElseThrow(() -> DavException.unauthorized("Authentication required (Bearer OIDC token)"));
        ctx.put(WebDavAuthFilter.CTX_PRINCIPAL, principal);
        ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, principal.userId());
        return principal;
    }
}
