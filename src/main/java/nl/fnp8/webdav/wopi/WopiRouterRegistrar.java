package nl.fnp8.webdav.wopi;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.file.AsyncFile;
import io.vertx.core.file.OpenOptions;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.ActiveRepositorySelector;
import nl.fnp8.webdav.spi.DavContentStream;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.DavPath;
import nl.fnp8.webdav.spi.DavPrincipal;
import nl.fnp8.webdav.spi.DavRepository;
import org.jboss.logging.Logger;
import org.jboss.logging.MDC;

/**
 * Mounts the WOPI Host REST endpoints ({@code /wopi/files/:fileId} and {@code /contents}) plus the
 * Collabora Online browser launcher ({@code /wopi/ui} and {@code /wopi/edit/:fileId}) onto the
 * Quarkus Vert.x {@link Router}, completely isolated from the WebDAV handlers.
 *
 * <p>All blocking FileNet P8 operations run on Java 21 Virtual Threads and emit structured audit logs
 * to {@code nl.fnp8.webdav.WIRE} (Grafana Loki) with {@code access_token} redacted.
 */
@ApplicationScoped
public class WopiRouterRegistrar {

    private static final Logger LOG = Logger.getLogger(WopiRouterRegistrar.class);
    private static final Logger AUDIT_LOG = Logger.getLogger("nl.fnp8.webdav.WIRE");
    private static final int STREAM_CHUNK = 64 * 1024;

    private final ExecutorService virtualThreads = Executors.newVirtualThreadPerTaskExecutor();

    @Inject
    Vertx vertx;

    @Inject
    WopiConfig wopiConfig;

    @Inject
    ActiveRepositorySelector repositorySelector;

    @Inject
    WopiIdentityResolver identityResolver;

    @Inject
    WopiTokenService tokenService;

    @Inject
    WopiSessionCoordinator sessionCoordinator;

    @Inject
    WopiDiscoveryClient discoveryClient;

    @Inject
    WopiUiPage uiPage;

    @Inject
    WopiOidcService oidcService;

    @Inject
    FileNetGraphQlValidator graphQlValidator;

    void registerRoutes(@Observes Router router) {
        if (!wopiConfig.enabled()) {
            LOG.info("WOPI Host module is disabled (wopi.enabled=false)");
            return;
        }

        // Structured WOPI wire-tap audit logger (redacts access_token!)
        router.route("/wopi/*").order(-500).handler(ctx -> {
            long startNanos = System.nanoTime();
            ctx.addBodyEndHandler(v -> logWopiAudit(ctx, startNanos));
            ctx.next();
        });

        // 0. Keycloak OIDC Authorization Code Flow + FileNet GraphQL ACCE validation
        router.route(HttpMethod.GET, "/wopi/oidc/login").order(-50).handler(this::handleOidcLogin);
        router.route(HttpMethod.GET, "/wopi/oidc/callback").order(-50).handler(this::handleOidcCallback);
        router.route(HttpMethod.GET, "/wopi/oidc/logout").order(-50).handler(this::handleOidcLogout);
        router.route(HttpMethod.GET, "/wopi/graphql/validate").order(-50).handler(this::handleGraphQlValidate);

        // 1. Browser launcher & Collabora iframe host pages
        router.route(HttpMethod.GET, "/wopi/ui").order(-50).handler(this::handleUiBrowser);
        router.route(HttpMethod.GET, "/wopi/edit/:fileId").order(-50).handler(this::handleEditPage);
        router.route(HttpMethod.POST, "/wopi/token").order(-50).handler(this::handleMintToken);

        // 2. WOPI Host API — CheckFileInfo
        router.route(HttpMethod.GET, "/wopi/files/:fileId").order(-50).handler(this::handleCheckFileInfo);

        // 3. WOPI Host API — GetFile
        router.route(HttpMethod.GET, "/wopi/files/:fileId/contents").order(-50).handler(this::handleGetFile);

        // 4. WOPI Host API — PutFile (streamed upload to temp file, then Virtual Thread FileNet write)
        router.route(HttpMethod.POST, "/wopi/files/:fileId/contents").order(-50).handler(this::handlePutFile);

        // 5. WOPI Host API — LOCK / GET_LOCK / REFRESH_LOCK / UNLOCK / UNLOCK_AND_RELOCK
        router.route(HttpMethod.POST, "/wopi/files/:fileId").order(-50).handler(this::handleLockOperation);

        LOG.infof("WOPI Host Router initialized (collabora=%s, hostUrl=%s, auth=%s, checkpointInterval=%ds)",
                wopiConfig.collaboraUrl(), wopiConfig.hostUrl(), wopiConfig.authMode(), wopiConfig.minorCheckpointIntervalSeconds());
    }

    private void handleOidcLogin(RoutingContext ctx) {
        if (!oidcService.isConfigured()) {
            sendText(ctx, 400, "Keycloak OIDC is not configured (set wopi.oidc-issuer and wopi.oidc-client-id)");
            return;
        }
        virtualThreads.execute(() -> {
            try {
                String redirectUrl = oidcService.createLoginRedirectUrl();
                ctx.response()
                        .setStatusCode(302)
                        .putHeader("Location", redirectUrl)
                        .end();
            } catch (Exception e) {
                LOG.errorf(e, "Failed starting Keycloak OIDC login");
                sendText(ctx, 502, "Kan niet verbinden met Keycloak: " + e.getMessage());
            }
        });
    }

    private void handleOidcCallback(RoutingContext ctx) {
        String error = ctx.request().getParam("error");
        if (error != null && !error.isBlank()) {
            String desc = ctx.request().getParam("error_description");
            sendText(ctx, 401, "Keycloak login geweigerd: " + error + (desc != null ? " (" + desc + ")" : ""));
            return;
        }
        String code = ctx.request().getParam("code");
        String state = ctx.request().getParam("state");

        virtualThreads.execute(() -> {
            try {
                WopiOidcService.OidcSession session = oidcService.completeCallback(code, state);
                ctx.put("wopi.user", session.principal().userId());
                ctx.response()
                        .setStatusCode(302)
                        .putHeader("Set-Cookie",
                                WopiOidcService.SESSION_COOKIE + "=" + session.sessionId()
                                        + "; Path=/wopi; HttpOnly; SameSite=Lax")
                        .putHeader("Location", "/wopi/ui")
                        .end();
            } catch (Exception e) {
                LOG.errorf(e, "Keycloak OIDC callback failed");
                sendText(ctx, 401, "Keycloak OIDC callback mislukt: " + e.getMessage());
            }
        });
    }

    private void handleOidcLogout(RoutingContext ctx) {
        var cookie = ctx.request().getCookie(WopiOidcService.SESSION_COOKIE);
        String sid = cookie != null ? cookie.getValue() : null;
        virtualThreads.execute(() -> {
            String logoutUrl = oidcService.logout(sid);
            ctx.response()
                    .setStatusCode(302)
                    .putHeader("Set-Cookie",
                            WopiOidcService.SESSION_COOKIE + "=; Path=/wopi; Max-Age=0; HttpOnly; SameSite=Lax")
                    .putHeader("Location", logoutUrl)
                    .end();
        });
    }

    private void handleGraphQlValidate(RoutingContext ctx) {
        String rawPath = ctx.request().getParam("path");
        if (rawPath == null || rawPath.isBlank()) {
            sendText(ctx, 400, "Missing query parameter 'path' (e.g. /docs/sample.docx)");
            return;
        }
        Optional<WopiOidcService.OidcSession> session = identityResolver.resolveOidcSession(ctx);
        String bearer = session.map(WopiOidcService.OidcSession::accessToken).orElse(null);
        if (bearer == null) {
            String auth = ctx.request().getHeader("Authorization");
            if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
                bearer = auth.substring(7).trim();
            }
        }
        String finalBearer = bearer;
        DavPath docPath = DavPath.of(rawPath);

        virtualThreads.execute(() -> {
            JsonObject result = graphQlValidator.validateDocument(docPath, finalBearer);
            session.ifPresent(s -> result.put("keycloakUser", new JsonObject()
                    .put("userId", s.principal().userId())
                    .put("displayName", s.principal().displayName())
                    .put("roles", s.principal().roles().stream().toList())
                    .put("groups", s.principal().groups().stream().toList())
                    .put("canWrite", s.principal().canWrite())));
            sendJson(ctx, 200, result);
        });
    }

    private void handleUiBrowser(RoutingContext ctx) {
        Optional<WopiPrincipal> resolved = identityResolver.resolve(ctx);
        if (resolved.isEmpty()) {
            if (oidcService.isConfigured() && "oidc".equalsIgnoreCase(wopiConfig.authMode())) {
                ctx.response().setStatusCode(302).putHeader("Location", "/wopi/oidc/login").end();
                return;
            }
            ctx.response().setStatusCode(401).end("WOPI authentication required (login via /wopi/oidc/login)");
            return;
        }
        WopiPrincipal user = resolved.get();
        Optional<WopiOidcService.OidcSession> oidcSession = identityResolver.resolveOidcSession(ctx);
        ctx.put("wopi.user", user.userId());

        String folderParam = ctx.request().getParam("folder");
        DavPath folderPath = (folderParam == null || folderParam.isBlank())
                ? DavPath.of(wopiConfig.defaultFolder())
                : DavPath.of(folderParam);

        virtualThreads.execute(() -> {
            try {
                DavRepository repo = repositorySelector.active();
                DavPrincipal davPrincipal = toDavPrincipal(user);
                List<DavNode> children = repo.listChildren(davPrincipal, folderPath);
                boolean reachable = discoveryClient.isCollaboraReachable();
                String html = uiPage.renderFolderBrowser(
                        folderPath, children, user, reachable, oidcService.isConfigured(), oidcSession.isPresent()
                );
                sendHtml(ctx, 200, html);
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.errorf(e, "Failed rendering /wopi/ui for folder %s", folderPath);
                sendText(ctx, 500, "Failed listing FileNet folder: " + e.getMessage());
            }
        });
    }

    private void handleEditPage(RoutingContext ctx) {
        Optional<WopiPrincipal> resolved = identityResolver.resolve(ctx);
        if (resolved.isEmpty()) {
            ctx.response().setStatusCode(401).end("WOPI authentication required");
            return;
        }
        WopiPrincipal user = resolved.get();
        ctx.put("wopi.user", user.userId());
        String fileId = ctx.pathParam("fileId");

        virtualThreads.execute(() -> {
            try {
                DavPath path = WopiFileIdCodec.decode(fileId);
                DavRepository repo = repositorySelector.active();
                DavDocument doc = requireDocument(repo, toDavPrincipal(user), path);
                WopiTokenService.IssuedToken issued = tokenService.issue(user, path);
                String actionUrl = discoveryClient.resolveEditorUrlSrc(doc.displayName());
                String html = uiPage.renderEditorHostPage(doc, user, actionUrl, issued);
                sendHtml(ctx, 200, html);
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.errorf(e, "Failed launching Collabora editor for fileId=%s", fileId);
                sendText(ctx, 500, "Failed opening document in Collabora: " + e.getMessage());
            }
        });
    }

    private void handleMintToken(RoutingContext ctx) {
        Optional<WopiPrincipal> resolved = identityResolver.resolve(ctx);
        if (resolved.isEmpty()) {
            ctx.response().setStatusCode(401).end("Authentication required");
            return;
        }
        WopiPrincipal user = resolved.get();
        ctx.put("wopi.user", user.userId());
        String rawPath = ctx.request().getParam("path");
        if (rawPath == null || rawPath.isBlank()) {
            sendText(ctx, 400, "Missing query parameter 'path'");
            return;
        }
        DavPath path = DavPath.of(rawPath);
        WopiTokenService.IssuedToken issued = tokenService.issue(user, path);
        JsonObject body = new JsonObject()
                .put("file_id", issued.fileId())
                .put("access_token", issued.accessToken())
                .put("access_token_ttl", issued.accessTokenTtlMillis())
                .put("user_id", user.userId())
                .put("can_write", user.canWrite())
                .put("wopi_src", stripTrailingSlash(wopiConfig.hostUrl()) + "/wopi/files/" + issued.fileId());
        sendJson(ctx, 200, body);
    }

    private void handleCheckFileInfo(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyWopiToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        WopiPrincipal user = verified.get().principal();
        ctx.put("wopi.user", user.userId());

        virtualThreads.execute(() -> {
            try {
                DavPath path = WopiFileIdCodec.decode(fileId);
                DavRepository repo = repositorySelector.active();
                DavDocument doc = requireDocument(repo, toDavPrincipal(user), path);

                Optional<WopiSessionCoordinator.LockStatus> lock = sessionCoordinator.inspectLock(path);
                boolean lockedByWebDav = lock.isPresent() && lock.get().origin() == WopiSessionCoordinator.LockOrigin.WEBDAV;
                boolean canWrite = user.canWrite() && !repo.isReadOnly() && !lockedByWebDav;

                JsonObject info = new JsonObject()
                        .put("BaseFileName", doc.displayName())
                        .put("Size", doc.contentLength())
                        .put("Version", doc.versionLabel() + "-" + doc.contentLength())
                        .put("OwnerId", "filenet")
                        .put("UserId", user.userId())
                        .put("UserFriendlyName", user.displayName())
                        .put("UserCanWrite", canWrite)
                        .put("ReadOnly", !canWrite)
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
                LOG.errorf(e, "WOPI CheckFileInfo failed for %s", fileId);
                sendText(ctx, 500, e.getMessage());
            }
        });
    }

    private void handleGetFile(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyWopiToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        WopiPrincipal user = verified.get().principal();
        ctx.put("wopi.user", user.userId());

        virtualThreads.execute(() -> {
            try {
                DavPath path = WopiFileIdCodec.decode(fileId);
                DavRepository repo = repositorySelector.active();
                DavPrincipal davPrincipal = toDavPrincipal(user);
                DavDocument doc = requireDocument(repo, davPrincipal, path);

                try (DavContentStream content = repo.openContent(davPrincipal, path)) {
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
                        res.write(Buffer.buffer(read == buf.length ? buf.clone() : java.util.Arrays.copyOf(buf, read)));
                    }
                    res.end();
                }
            } catch (DavException e) {
                sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.errorf(e, "WOPI GetFile failed for %s", fileId);
                sendText(ctx, 500, e.getMessage());
            }
        });
    }

    private void handlePutFile(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyWopiToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        WopiPrincipal user = verified.get().principal();
        ctx.put("wopi.user", user.userId());
        if (!user.canWrite()) {
            sendText(ctx, 403, "User does not have write permission (RBAC)");
            return;
        }

        String wopiLockId = ctx.request().getHeader("X-WOPI-Lock");
        ctx.request().pause();
        Path tempFile;
        try {
            tempFile = Files.createTempFile("fnp8-wopi-put-", ".tmp");
        } catch (IOException e) {
            ctx.request().resume();
            sendText(ctx, 500, "Failed creating temp file for WOPI PutFile");
            return;
        }

        vertx.fileSystem().open(tempFile.toString(), new OpenOptions().setWrite(true).setCreate(true).setTruncateExisting(true))
                .onSuccess(asyncFile -> pipePutFile(ctx, fileId, wopiLockId, user, tempFile, asyncFile))
                .onFailure(err -> {
                    deleteQuietly(tempFile);
                    ctx.request().resume();
                    sendText(ctx, 500, "Failed opening temp file: " + err.getMessage());
                });
    }

    private void pipePutFile(
            RoutingContext ctx,
            String fileId,
            String wopiLockId,
            WopiPrincipal user,
            Path tempFile,
            AsyncFile asyncFile
    ) {
        ctx.request().pipeTo(asyncFile)
                .onSuccess(v -> virtualThreads.execute(() -> {
                    try {
                        DavPath path = WopiFileIdCodec.decode(fileId);
                        DavRepository repo = repositorySelector.active();
                        if (repo.isReadOnly()) {
                            sendText(ctx, 403, "Backend repository is read-only");
                            return;
                        }
                        DavPrincipal davPrincipal = toDavPrincipal(user);
                        DavDocument existing = requireDocument(repo, davPrincipal, path);
                        long uploadLength = Files.size(tempFile);

                        WopiSessionCoordinator.PutResult result;
                        try (InputStream in = Files.newInputStream(tempFile)) {
                            result = sessionCoordinator.putFile(
                                    path,
                                    wopiLockId,
                                    user,
                                    repo,
                                    davPrincipal,
                                    in,
                                    uploadLength,
                                    existing.contentType(),
                                    existing.contentLength()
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
                        JsonObject body = new JsonObject()
                                .put("LastModifiedTime", saved.lastModifiedAt().toString());
                        ctx.response()
                                .setStatusCode(200)
                                .putHeader("Content-Type", "application/json; charset=utf-8")
                                .putHeader("X-WOPI-ItemVersion", saved.versionLabel() + "-" + saved.contentLength())
                                .end(body.encode());
                    } catch (DavException e) {
                        sendText(ctx, e.statusCode(), e.getMessage());
                    } catch (Exception e) {
                        LOG.errorf(e, "WOPI PutFile failed for %s", fileId);
                        sendText(ctx, 500, e.getMessage());
                    } finally {
                        deleteQuietly(tempFile);
                    }
                }))
                .onFailure(err -> {
                    deleteQuietly(tempFile);
                    sendText(ctx, 500, "Failed streaming WOPI PutFile body: " + err.getMessage());
                });
    }

    private void handleLockOperation(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        Optional<WopiTokenService.VerifiedToken> verified = verifyWopiToken(ctx, fileId);
        if (verified.isEmpty()) {
            sendText(ctx, 401, "Invalid or expired WOPI access_token");
            return;
        }
        WopiPrincipal user = verified.get().principal();
        ctx.put("wopi.user", user.userId());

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
                DavRepository repo = repositorySelector.active();
                DavPrincipal davPrincipal = toDavPrincipal(user);
                requireDocument(repo, davPrincipal, path);

                switch (op) {
                    case "LOCK" -> {
                        if (!user.canWrite() || repo.isReadOnly()) {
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
                        WopiSessionCoordinator.UnlockResult res = sessionCoordinator.unlock(path, lockId, user, repo, davPrincipal);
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
                LOG.errorf(e, "WOPI %s failed for %s", op, fileId);
                sendText(ctx, 500, e.getMessage());
            }
        });
    }

    private Optional<WopiTokenService.VerifiedToken> verifyWopiToken(RoutingContext ctx, String fileId) {
        String token = ctx.request().getParam("access_token");
        if (token == null || token.isBlank()) {
            String auth = ctx.request().getHeader("Authorization");
            if (auth != null && auth.regionMatches(true, 0, "Bearer ", 0, 7)) {
                token = auth.substring(7).trim();
            }
        }
        return tokenService.verify(token, fileId);
    }

    private static DavDocument requireDocument(DavRepository repo, DavPrincipal principal, DavPath path) {
        DavNode node = repo.find(principal, path)
                .orElseThrow(() -> DavException.notFound("Document not found: " + path));
        if (!(node instanceof DavDocument doc)) {
            throw DavException.badRequest("WOPI target is a folder, not a document: " + path);
        }
        return doc;
    }

    private static DavPrincipal toDavPrincipal(WopiPrincipal user) {
        // Service-account technical connection to FileNet WSI while carrying the real WOPI/Keycloak user ID for audit
        return DavPrincipal.serviceAccount(user.userId() + "(wopi)");
    }

    private static void sendLockOpResult(RoutingContext ctx, WopiSessionCoordinator.LockOpResult res) {
        var httpRes = ctx.response().setStatusCode(res.statusCode());
        if (res.lockHeader() != null) {
            httpRes.putHeader("X-WOPI-Lock", res.lockHeader());
        }
        httpRes.end(res.errorMessage() != null ? res.errorMessage() : "");
    }

    private static void sendJson(RoutingContext ctx, int status, JsonObject body) {
        byte[] bytes = body.encode().getBytes(StandardCharsets.UTF_8);
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "application/json; charset=utf-8")
                .putHeader("Content-Length", String.valueOf(bytes.length))
                .end(Buffer.buffer(bytes));
    }

    private static void sendHtml(RoutingContext ctx, int status, String html) {
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "text/html; charset=utf-8")
                .putHeader("Content-Length", String.valueOf(bytes.length))
                .end(Buffer.buffer(bytes));
    }

    private static void sendText(RoutingContext ctx, int status, String text) {
        if (ctx.response().ended()) {
            return;
        }
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "text/plain; charset=utf-8")
                .end(text == null ? "" : text);
    }

    private void logWopiAudit(RoutingContext ctx, long startNanos) {
        long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
        String method = ctx.request().method().name();
        String path = ctx.request().path();
        int status = ctx.response().getStatusCode();
        String override = ctx.request().getHeader("X-WOPI-Override");
        String user = ctx.get("wopi.user");
        String label = override != null ? method + "/" + override : method;

        MDC.put("webdav.client", "WOPI-Collabora");
        MDC.put("webdav.method", label);
        MDC.put("webdav.path", path);
        MDC.put("webdav.status", String.valueOf(status));
        MDC.put("webdav.duration_ms", String.valueOf(durationMs));
        try {
            String msg = "WOPI " + label + " " + path + " -> " + status + " (" + durationMs + "ms)"
                    + (user != null ? " user=" + user : "");
            if (status >= 500) {
                AUDIT_LOG.error(msg);
            } else if (status >= 400) {
                AUDIT_LOG.warn(msg);
            } else {
                AUDIT_LOG.info(msg);
            }
        } finally {
            MDC.remove("webdav.client");
            MDC.remove("webdav.method");
            MDC.remove("webdav.path");
            MDC.remove("webdav.status");
            MDC.remove("webdav.duration_ms");
        }
    }

    private static String extractOrigin(String url) {
        if (url == null) {
            return "*";
        }
        return url.replace("host.docker.internal", "localhost");
    }

    private static String stripTrailingSlash(String url) {
        return url != null && url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    private static void deleteQuietly(Path p) {
        try {
            Files.deleteIfExists(p);
        } catch (IOException ignore) {
        }
    }

    @PreDestroy
    void shutdown() {
        virtualThreads.shutdown();
    }
}
