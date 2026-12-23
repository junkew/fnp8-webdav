package nl.ecm.gateway.protocol.wopi;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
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
import nl.ecm.gateway.protocol.http.TempFileUploadStreamer;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Handles the core WOPI Host REST protocol endpoints: {@code CheckFileInfo}, {@code GetFile},
 * {@code PutFile}, and lock operations ({@code LOCK}, {@code GET_LOCK}, {@code REFRESH_LOCK},
 * {@code UNLOCK}, {@code UNLOCK_AND_RELOCK}).
 */
@ApplicationScoped
public class WopiFileHandler {

    private static final Logger LOG = LoggerFactory.getLogger(WopiFileHandler.class);
    private static final int STREAM_CHUNK = 64 * 1024;

    @Inject
    WopiConfig wopiConfig;

    @Inject
    WopiTokenService tokenService;

    @Inject
    WopiSessionCoordinator sessionCoordinator;

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    VirtualThreadExecutor virtualThreads;

    @Inject
    TempFileUploadStreamer uploadStreamer;

    @Inject
    ContentDownloadRateLimiter contentDownloadRateLimiter;

    public void checkFileInfo(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        GatewayPrincipal user = verified.get().principal();
        boolean tokenCanWrite = verified.get().canWrite();
        ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

        virtualThreads.execute(() -> {
            try {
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
                        .put("PostMessageOrigin", extractOrigin(wopiConfig.hostUrl()))
                        .put("EnableOwnerTermination", false)
                        .put("DisableExport", false)
                        .put("DisablePrint", false);

                sendJson(ctx, 200, info);
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("WOPI CheckFileInfo failed for {}", fileId, e);
                sendText(ctx, 500, e.getMessage());
            }
        });
    }

    public void getFile(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        GatewayPrincipal user = verified.get().principal();
        ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

        virtualThreads.execute(() -> {
            try {
                DavPath path = WopiFileIdCodec.decode(fileId);
                contentDownloadRateLimiter.enforce(ctx, user, path);
                FilteringDavRepository repo = repositoryRegistry.active();
                DavDocument doc = requireDocument(repo, user, path);

                try (DavContentStream content = repo.openContent(user, path)) {
                    var res = ctx.response()
                            .setStatusCode(200)
                            .putHeader("Content-Type", "application/octet-stream")
                            .putHeader("X-WOPI-ItemVersion", doc.versionLabel() + "-" + doc.contentLength());
                    if (content.contentLength() >= 0) {
                        res.putHeader("Content-Length", String.valueOf(content.contentLength()));
                    } else {
                        res.setChunked(true);
                    }
                    byte[] buf = new byte[STREAM_CHUNK];
                    int read;
                    while ((read = content.stream().read(buf)) != -1) {
                        res.write(Buffer.buffer(read == buf.length ? buf.clone() : Arrays.copyOf(buf, read)));
                    }
                    res.end();
                }
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("WOPI GetFile failed for {}", fileId, e);
                sendText(ctx, 500, e.getMessage());
            }
        });
    }

    public void putFile(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        GatewayPrincipal user = verified.get().principal();
        ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());
        if (!verified.get().canWrite()) {
            sendText(ctx, 403, "User does not have write permission (RBAC)");
            return;
        }

        String wopiLockId = ctx.request().getHeader("X-WOPI-Lock");
        uploadStreamer.streamToTempFile(
                ctx,
                "ecm-wopi-put-",
                tempFile -> executePutFile(ctx, fileId, wopiLockId, user, tempFile),
                err -> sendText(ctx, 500, "Failed streaming WOPI PutFile body: " + err.getMessage())
        );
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
                sendText(ctx, 500, e.getMessage());
            } finally {
                TempFileUploadStreamer.deleteQuietly(tempFile);
            }
        });
    }

    public void lockOperation(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        GatewayPrincipal user = verified.get().principal();
        boolean tokenCanWrite = verified.get().canWrite();
        ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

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
                sendText(ctx, 500, e.getMessage());
            }
        });
    }

    private Optional<WopiTokenService.VerifiedToken> verifyToken(RoutingContext ctx, String fileId) {
        String token = ctx.request().getParam("access_token");
        if (token == null || token.isBlank()) {
            String auth = ctx.request().getHeader("Authorization");
            if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
                token = auth.substring(7).trim();
            }
        }
        return tokenService.verify(token, fileId);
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

    static void sendJson(RoutingContext ctx, int status, JsonObject body) {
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
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "text/plain; charset=utf-8")
                .end(text == null ? "" : text);
    }

    private static String extractOrigin(String url) {
        return url == null ? "*" : url.replace("host.docker.internal", "localhost");
    }
}
