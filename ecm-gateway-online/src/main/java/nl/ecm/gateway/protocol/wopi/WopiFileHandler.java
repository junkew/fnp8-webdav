package nl.ecm.gateway.protocol.wopi;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Optional;

import io.vertx.core.Context;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.protocol.http.HttpStreamUtil;
import nl.ecm.gateway.protocol.http.TempFileUploadStreamer;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;
import nl.ecm.gateway.security.RedirectUrlValidator;
import nl.ecm.gateway.security.WebDavAuthFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Handles the core WOPI Host REST protocol endpoints: {@code CheckFileInfo}, {@code GetFile},
 * {@code PutFile}, and lock operations ({@code LOCK}, {@code GET_LOCK}, {@code REFRESH_LOCK},
 * {@code UNLOCK}, {@code UNLOCK_AND_RELOCK}).
 *
 * <p>Enforces MS-WOPI cryptographic proof-key verification (when enabled), OIDC session-backed token
 * revocation, outbound Netty backpressure streaming, and bounded bulkhead {@code 503} rejection.
 */
@ApplicationScoped
public class WopiFileHandler {

    private static final Logger LOG = LoggerFactory.getLogger(WopiFileHandler.class);

    private final WopiConfig wopiConfig;
    private final WopiTokenService tokenService;
    private final WopiDiscoveryClient discoveryClient;
    private final WopiSessionCoordinator sessionCoordinator;
    private final RepositoryRegistry repositoryRegistry;
    private final VirtualThreadExecutor virtualThreads;
    private final TempFileUploadStreamer uploadStreamer;
    private final ContentDownloadRateLimiter contentDownloadRateLimiter;

    @Inject
    public WopiFileHandler(
            WopiConfig wopiConfig,
            WopiTokenService tokenService,
            WopiDiscoveryClient discoveryClient,
            WopiSessionCoordinator sessionCoordinator,
            RepositoryRegistry repositoryRegistry,
            VirtualThreadExecutor virtualThreads,
            TempFileUploadStreamer uploadStreamer,
            ContentDownloadRateLimiter contentDownloadRateLimiter
    ) {
        this.wopiConfig = wopiConfig;
        this.tokenService = tokenService;
        this.discoveryClient = discoveryClient;
        this.sessionCoordinator = sessionCoordinator;
        this.repositoryRegistry = repositoryRegistry;
        this.virtualThreads = virtualThreads;
        this.uploadStreamer = uploadStreamer;
        this.contentDownloadRateLimiter = contentDownloadRateLimiter;
    }

    public void checkFileInfo(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        String rawToken = extractToken(ctx);
        virtualThreads.execute(() -> {
            try {
                Optional<WopiTokenService.VerifiedToken> verified = verifyTokenAndProof(ctx, fileId, rawToken);
                if (verified.isEmpty()) {
                    return;
                }
                GatewayPrincipal user = verified.get().principal();
                boolean tokenCanWrite = verified.get().canWrite();
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

                DavPath path = WopiFileIdCodec.decode(fileId);
                FilteringDavRepository repo = repositoryRegistry.active();
                DavDocument doc = requireDocument(repo, user, path);

                Optional<WopiSessionCoordinator.LockStatus> lock = sessionCoordinator.inspectLock(path);
                boolean lockedByWebDav = lock.isPresent() && lock.get().origin() == WopiSessionCoordinator.LockOrigin.WEBDAV;
                boolean effectiveCanWrite = tokenCanWrite && !repo.isReadOnly() && !lockedByWebDav;

                JsonObject info = new JsonObject()
                        .put("BaseFileName", doc.displayName())
                        .put("Size", doc.contentLength())
                        .put("Version", doc.versionLabel() + "-" + doc.contentLength())
                        .put("OwnerId", repo.backendName())
                        .put("UserId", user.userId())
                        .put("UserFriendlyName", user.displayName())
                        .put("UserCanWrite", effectiveCanWrite)
                        .put("ReadOnly", !effectiveCanWrite)
                        .put("SupportsLocks", true)
                        .put("SupportsGetLock", true)
                        .put("SupportsUpdate", true)
                        .put("SupportsExtendedLockLength", true)
                        .put("UserCanNotWriteRelative", true)
                        .put("LastModifiedTime", doc.lastModifiedAt().toString())
                        .put("PostMessageOrigin", resolvePostMessageOrigin())
                        .put("EnableOwnerTermination", false)
                        .put("DisableExport", false)
                        .put("DisablePrint", false);

                sendJson(ctx, 200, info);
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("WOPI CheckFileInfo failed for {}", fileId, e);
                sendText(ctx, 500, "Internal WOPI error");
            }
        }, () -> sendBusy(ctx));
    }

    public void getFile(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        String rawToken = extractToken(ctx);
        virtualThreads.execute(() -> {
            try {
                Optional<WopiTokenService.VerifiedToken> verified = verifyTokenAndProof(ctx, fileId, rawToken);
                if (verified.isEmpty()) {
                    return;
                }
                GatewayPrincipal user = verified.get().principal();
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

                DavPath path = WopiFileIdCodec.decode(fileId);
                contentDownloadRateLimiter.enforce(ctx, user, path);
                FilteringDavRepository repo = repositoryRegistry.active();
                DavDocument doc = requireDocument(repo, user, path);

                try (DavContentStream content = repo.openContent(user, path)) {
                    var res = ctx.response()
                            .setStatusCode(200)
                            .putHeader("Content-Type", "application/octet-stream")
                            .putHeader("X-WOPI-ItemVersion", doc.versionLabel() + "-" + doc.contentLength());
                    long maxBytes = content.contentLength() >= 0 ? content.contentLength() : Long.MAX_VALUE;
                    if (content.contentLength() >= 0) {
                        res.putHeader("Content-Length", String.valueOf(content.contentLength()));
                    } else {
                        res.setChunked(true);
                    }
                    HttpStreamUtil.streamWithBackpressure(content.stream(), res, maxBytes);
                    if (!res.ended()) {
                        res.end();
                    }
                }
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("WOPI GetFile failed for {}", fileId, e);
                sendText(ctx, 500, "Internal WOPI download error");
            }
        }, () -> sendBusy(ctx));
    }

    public void putFile(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        String rawToken = extractToken(ctx);
        String wopiLockId = ctx.request().getHeader("X-WOPI-Lock");
        Context reqContext = Vertx.currentContext();
        if (!ctx.request().isEnded()) {
            ctx.request().pause();
        }
        // Verify token + proof BEFORE streaming upload bytes to disk
        virtualThreads.execute(() -> {
            Optional<WopiTokenService.VerifiedToken> verified = verifyTokenAndProof(ctx, fileId, rawToken);
            if (verified.isEmpty()) {
                return;
            }
            GatewayPrincipal user = verified.get().principal();
            ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());
            if (!verified.get().canWrite()) {
                sendText(ctx, 403, "User does not have write permission (RBAC)");
                return;
            }
            Runnable streamBody = () -> uploadStreamer.streamToTempFile(
                    ctx,
                    "ecm-wopi-put-",
                    tempFile -> executePutFile(ctx, fileId, wopiLockId, user, tempFile),
                    err -> {
                        if (err instanceof DavException de) {
                            sendText(ctx, de.statusCode(), de.getMessage());
                        } else {
                            sendText(ctx, 500, "Failed streaming WOPI PutFile body");
                        }
                    }
            );
            if (reqContext != null) {
                reqContext.runOnContext(v -> streamBody.run());
            } else {
                ctx.vertx().runOnContext(v -> streamBody.run());
            }
        }, () -> sendBusy(ctx));
    }

    private void executePutFile(
            RoutingContext ctx,
            String fileId,
            String wopiLockId,
            GatewayPrincipal user,
            Path tempFile
    ) {
        virtualThreads.execute(() -> {
            try {
                DavPath path = WopiFileIdCodec.decode(fileId);
                FilteringDavRepository repo = repositoryRegistry.active();
                if (repo.isReadOnly()) {
                    sendText(ctx, 403, "Backend repository is read-only");
                    return;
                }
                DavDocument existing = requireDocument(repo, user, path);
                long uploadLength = Files.size(tempFile);

                WopiSessionCoordinator.PutResult result;
                try (InputStream in = Files.newInputStream(tempFile)) {
                    result = sessionCoordinator.putFile(
                            path, wopiLockId, user, repo, in, uploadLength, existing.contentType(), existing.contentLength()
                    );
                }

                if (result.statusCode() != 200) {
                    var res = ctx.response().setStatusCode(result.statusCode());
                    if (result.lockHeader() != null) {
                        res.putHeader("X-WOPI-Lock", result.lockHeader());
                    }
                    res.end(result.errorMessage() != null ? result.errorMessage() : "");
                    return;
                }

                DavDocument saved = result.document();
                JsonObject body = new JsonObject().put("LastModifiedTime", saved.lastModifiedAt().toString());
                ctx.response()
                        .setStatusCode(200)
                        .putHeader("Content-Type", "application/json; charset=utf-8")
                        .putHeader("X-WOPI-ItemVersion", saved.versionLabel() + "-" + saved.contentLength())
                        .end(body.encode());
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("WOPI PutFile failed for {}", fileId, e);
                sendText(ctx, 500, "Internal WOPI save error");
            } finally {
                TempFileUploadStreamer.deleteQuietly(tempFile);
            }
        }, () -> {
            TempFileUploadStreamer.deleteQuietly(tempFile);
            sendBusy(ctx);
        });
    }

    public void lockOperation(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        String rawToken = extractToken(ctx);
        String override = ctx.request().getHeader("X-WOPI-Override");
        String lockId = ctx.request().getHeader("X-WOPI-Lock");
        String oldLockId = ctx.request().getHeader("X-WOPI-OldLock");
        if (override == null || override.isBlank()) {
            sendText(ctx, 400, "Missing X-WOPI-Override header");
            return;
        }
        String op = override.trim().toUpperCase(Locale.ROOT);

        virtualThreads.execute(() -> {
            try {
                Optional<WopiTokenService.VerifiedToken> verified = verifyTokenAndProof(ctx, fileId, rawToken);
                if (verified.isEmpty()) {
                    return;
                }
                GatewayPrincipal user = verified.get().principal();
                boolean tokenCanWrite = verified.get().canWrite();
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

                DavPath path = WopiFileIdCodec.decode(fileId);
                FilteringDavRepository repo = repositoryRegistry.active();
                requireDocument(repo, user, path);

                switch (op) {
                    case "LOCK" -> {
                        if (!tokenCanWrite || repo.isReadOnly()) {
                            sendText(ctx, 403, "Write permission required for LOCK");
                            return;
                        }
                        WopiSessionCoordinator.LockOpResult res = (oldLockId != null && !oldLockId.isBlank())
                                ? sessionCoordinator.unlockAndRelock(path, lockId, oldLockId, user)
                                : sessionCoordinator.lock(path, lockId, user);
                        sendLockOpResult(ctx, res);
                    }
                    case "GET_LOCK" -> sendLockOpResult(ctx, sessionCoordinator.getLock(path));
                    case "REFRESH_LOCK" -> sendLockOpResult(ctx, sessionCoordinator.refreshLock(path, lockId, user));
                    case "UNLOCK" -> {
                        WopiSessionCoordinator.UnlockResult res = sessionCoordinator.unlock(path, lockId, user, repo);
                        var httpRes = ctx.response().setStatusCode(res.statusCode());
                        if (res.lockHeader() != null) {
                            httpRes.putHeader("X-WOPI-Lock", res.lockHeader());
                        }
                        if (res.finalizedDoc() != null) {
                            httpRes.putHeader("X-WOPI-ItemVersion",
                                    res.finalizedDoc().versionLabel() + "-" + res.finalizedDoc().contentLength());
                        }
                        httpRes.end();
                    }
                    default -> sendText(ctx, 501, "Unsupported X-WOPI-Override operation: " + op);
                }
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("WOPI {} failed for {}", op, fileId, e);
                sendText(ctx, 500, "Internal WOPI lock error");
            }
        }, () -> sendBusy(ctx));
    }

    private Optional<WopiTokenService.VerifiedToken> verifyTokenAndProof(
            RoutingContext ctx,
            String fileId,
            String rawToken
    ) {
        Optional<WopiTokenService.VerifiedToken> verified = tokenService.verify(rawToken, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return Optional.empty();
        }
        boolean requireProof = wopiConfig != null && wopiConfig.proofKeyRequired()
                && (RuntimeMode.current().isProduction() || discoveryClient.hasProofKey());
        if (requireProof) {
            String ts = ctx.request().getHeader("X-WOPI-TimeStamp");
            String proof = ctx.request().getHeader("X-WOPI-Proof");
            String proofOld = ctx.request().getHeader("X-WOPI-ProofOld");
            String baseUrl = wopiConfig.hostUrl().endsWith("/")
                    ? wopiConfig.hostUrl().substring(0, wopiConfig.hostUrl().length() - 1)
                    : wopiConfig.hostUrl();
            String fullUrl = baseUrl + ctx.request().uri();
            if (!discoveryClient.verifyWopiProof(rawToken, fullUrl, ts, proof, proofOld)) {
                LOG.warn("Rejected WOPI callback with invalid or missing X-WOPI-Proof for fileId={}", fileId);
                sendText(ctx, 500, "Invalid WOPI proof key signature");
                return Optional.empty();
            }
        }
        return verified;
    }

    private static String extractToken(RoutingContext ctx) {
        String token = ctx.request().getParam("access_token");
        if (token == null || token.isBlank()) {
            String auth = ctx.request().getHeader("Authorization");
            if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
                token = auth.substring(7).trim();
            }
        }
        return token;
    }

    static DavDocument requireDocument(FilteringDavRepository repo, GatewayPrincipal principal, DavPath path) {
        DavNode node = repo.find(principal, path)
                .orElseThrow(() -> DavException.notFound("Document not found: " + path));
        if (!(node instanceof DavDocument doc)) {
            throw DavException.badRequest("WOPI target is a folder, not a document: " + path);
        }
        return doc;
    }

    private static void sendLockOpResult(RoutingContext ctx, WopiSessionCoordinator.LockOpResult res) {
        var httpRes = ctx.response().setStatusCode(res.statusCode());
        if (res.lockHeader() != null) {
            httpRes.putHeader("X-WOPI-Lock", res.lockHeader());
        }
        httpRes.end(res.errorMessage() != null ? res.errorMessage() : "");
    }

    private static void sendBusy(RoutingContext ctx) {
        if (!ctx.response().ended() && !ctx.response().headWritten()) {
            ctx.response().putHeader("Retry-After", "2");
            sendText(ctx, 503, "Gateway busy: WOPI concurrency limit reached");
        }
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
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "application/json; charset=utf-8")
                .putHeader("Content-Length", String.valueOf(bytes.length))
                .end(Buffer.buffer(bytes));
    }

    static void sendText(RoutingContext ctx, int status, String text) {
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
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "text/plain; charset=utf-8")
                .end(text == null ? "" : text);
    }

    private String resolvePostMessageOrigin() {
        if (wopiConfig != null && wopiConfig.publicUrl().isPresent() && !wopiConfig.publicUrl().get().isBlank()) {
            String origin = RedirectUrlValidator.extractCspOrigin(wopiConfig.publicUrl().get());
            if (!origin.isEmpty()) {
                return origin;
            }
        }
        String raw = wopiConfig == null ? null : wopiConfig.hostUrl();
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String candidate = raw.replace("host.docker.internal", "localhost");
        String origin = RedirectUrlValidator.extractCspOrigin(candidate);
        return origin.isEmpty() ? candidate : origin;
    }
}
