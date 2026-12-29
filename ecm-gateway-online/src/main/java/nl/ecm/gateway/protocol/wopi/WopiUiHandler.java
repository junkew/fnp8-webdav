package nl.ecm.gateway.protocol.wopi;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import io.vertx.core.Context;
import io.vertx.core.Vertx;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.DocumentMetadataValidator;
import nl.ecm.gateway.core.port.NamingConventionRule;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.MimeTypeResolver;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.protocol.http.VertxJsonBridge;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.RedirectUrlValidator;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Handles the WOPI browser launcher ({@code /wopi/ui}), folder policy management ({@code /wopi/folder/policy}),
 * interactive create/policy testing ({@code /wopi/folder/create}), editor host page ({@code /wopi/edit/:fileId}),
 * token minting ({@code /wopi/token}), and authenticated metadata validation ({@code /wopi/metadata/validate}).
 */
@ApplicationScoped
public class WopiUiHandler {

    private static final Logger LOG = LoggerFactory.getLogger(WopiUiHandler.class);
    private static final int MAX_UI_JSON_BYTES = 256 * 1024;

    private final GatewayConfig gatewayConfig;
    private final WopiConfig wopiConfig;
    private final WopiIdentityResolver identityResolver;
    private final WopiTokenService tokenService;
    private final WopiDiscoveryClient discoveryClient;
    private final WopiUiPage uiPage;
    private final KeycloakOidcClient oidcClient;
    private final RepositoryRegistry repositoryRegistry;
    private final EffectivePermissionEvaluator permissionEvaluator;
    private final VirtualThreadExecutor virtualThreads;
    private final SecurityAlertEmitter alertEmitter;

    @Inject
    public WopiUiHandler(
            GatewayConfig gatewayConfig,
            WopiConfig wopiConfig,
            WopiIdentityResolver identityResolver,
            WopiTokenService tokenService,
            WopiDiscoveryClient discoveryClient,
            WopiUiPage uiPage,
            KeycloakOidcClient oidcClient,
            RepositoryRegistry repositoryRegistry,
            EffectivePermissionEvaluator permissionEvaluator,
            VirtualThreadExecutor virtualThreads,
            SecurityAlertEmitter alertEmitter
    ) {
        this.gatewayConfig = gatewayConfig;
        this.wopiConfig = wopiConfig;
        this.identityResolver = identityResolver;
        this.tokenService = tokenService;
        this.discoveryClient = discoveryClient;
        this.uiPage = uiPage;
        this.oidcClient = oidcClient;
        this.repositoryRegistry = repositoryRegistry;
        this.permissionEvaluator = permissionEvaluator;
        this.virtualThreads = virtualThreads;
        this.alertEmitter = alertEmitter;
    }

    public void renderUiBrowser(RoutingContext ctx) {
        String folderParam = ctx.request().getParam("folder");
        boolean explicitFolder = folderParam != null && !folderParam.isBlank();
        DavPath requestedPath = explicitFolder
                ? DavPath.of(folderParam)
                : DavPath.of(wopiConfig.defaultFolder());

        virtualThreads.execute(() -> {
            try {
                Optional<GatewayPrincipal> resolved = identityResolver.resolve(ctx);
                if (resolved.isEmpty()) {
                    if (oidcClient.isConfigured() && "oidc".equalsIgnoreCase(wopiConfig.authMode())) {
                        ctx.response().setStatusCode(302).putHeader("Location", "/wopi/oidc/login").end();
                        return;
                    }
                    WopiFileHandler.sendText(ctx, 401, "WOPI authentication required (login via /wopi/oidc/login)");
                    return;
                }
                GatewayPrincipal user = resolved.get();
                boolean canWrite = identityResolver.canWrite(user);
                Optional<OidcSessionStore.OidcSession> oidcSession = identityResolver.resolveOidcSession(ctx);
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

                FilteringDavRepository repo = repositoryRegistry.active();
                DavPath folderPath = requestedPath;
                Optional<DavNode> currentNode = repo.find(user, folderPath);
                if (!explicitFolder && currentNode.isEmpty() && !folderPath.isRoot()) {
                    folderPath = DavPath.of("/");
                    currentNode = repo.find(user, folderPath);
                }
                FolderWritePolicy currentPolicy = currentNode.map(FolderWritePolicy::fromNode)
                        .orElse(FolderWritePolicy.UNRESTRICTED);
                List<DavNode> children = repo.listChildren(user, folderPath);
                boolean reachable = discoveryClient.isCollaboraReachable();
                boolean hasValidator = repositoryRegistry.activeMetadataValidator().isPresent();
                String html = uiPage.renderFolderBrowser(
                        repo.backendName(),
                        folderPath,
                        currentPolicy,
                        children,
                        user,
                        canWrite,
                        reachable,
                        oidcClient.isConfigured(),
                        oidcSession.isPresent(),
                        hasValidator
                );
                String uiCsp = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                        + "img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
                sendHtml(ctx, 200, html, uiCsp);
            } catch (DavException e) {
                WopiFileHandler.sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("Failed rendering /wopi/ui for folder {}", requestedPath, e);
                WopiFileHandler.sendText(ctx, 500, "Failed listing folder");
            }
        }, () -> sendBusyText(ctx));
    }

    public void updateFolderPolicy(RoutingContext ctx) {
        if (!requireSameOriginCsrf(ctx)) {
            return;
        }
        Context reqContext = Vertx.currentContext();
        if (!ctx.request().isEnded()) {
            ctx.request().pause();
        }
        virtualThreads.execute(() -> {
            Optional<GatewayPrincipal> resolved = identityResolver.resolve(ctx);
            if (resolved.isEmpty()) {
                WopiFileHandler.sendJson(ctx, 401, new JsonObject().put("ok", false).put("error", "Authenticatie vereist"));
                return;
            }
            GatewayPrincipal user = resolved.get();
            ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());
            if (!identityResolver.canWrite(user)) {
                WopiFileHandler.sendJson(ctx, 403, new JsonObject()
                        .put("ok", false)
                        .put("error", "Gebruiker '" + user.userId() + "' heeft alleen-lezen rechten en mag geen mapregels wijzigen."));
                return;
            }
            Runnable readBody = () -> readJsonBody(ctx, body -> virtualThreads.execute(() -> {
                try {
                    String rawPath = body.getString("path", "/");
                    DavPath folderPath = DavPath.of(rawPath);
                    enforceRbacIfEnabled(user, folderPath, EcmCapability.ACL_MANAGE, true);

                    boolean allowFiles = body.getBoolean("allowFiles", true);
                    boolean allowSubfolders = body.getBoolean("allowSubfolders", true);
                    String extRaw = body.getString("allowedExtensions", "");
                    String reason = body.getString("reason", "");

                    FolderWritePolicy policy = new FolderWritePolicy(
                            allowFiles,
                            allowSubfolders,
                            FolderWritePolicy.parseExtensions(extRaw),
                            reason
                    );

                    FilteringDavRepository repo = repositoryRegistry.active();
                    Optional<DavNode> target = repo.find(user, folderPath);
                    if (target.isEmpty() || !(target.get() instanceof DavCollection)) {
                        WopiFileHandler.sendJson(ctx, 404, new JsonObject()
                                .put("ok", false)
                                .put("error", "Map niet gevonden: " + folderPath.value()));
                        return;
                    }

                    Map<DavPropertyName, Integer> results = repo.updateProperties(user, folderPath, policy.toPropertyUpdates());
                    List<String> failedProps = results.entrySet().stream()
                            .filter(e -> e.getValue() >= 400)
                            .map(e -> e.getKey().localName() + " (" + e.getValue() + ")")
                            .toList();

                    if (!failedProps.isEmpty()) {
                        WopiFileHandler.sendJson(ctx, 409, new JsonObject()
                                .put("ok", false)
                                .put("error", "Backend '" + repo.backendName()
                                        + "' kon niet alle mapregels opslaan: " + String.join(", ", failedProps)));
                        return;
                    }

                    WopiFileHandler.sendJson(ctx, 200, new JsonObject()
                            .put("ok", true)
                            .put("path", folderPath.value())
                            .put("policy", new JsonObject()
                                    .put("allowFiles", policy.allowFiles())
                                    .put("allowSubfolders", policy.allowSubfolders())
                                    .put("allowedExtensions", new JsonArray(policy.allowedExtensions()))
                                    .put("reason", policy.reason())));
                } catch (DavException e) {
                    WopiFileHandler.sendJson(ctx, e.statusCode(), new JsonObject()
                            .put("ok", false)
                            .put("error", e.getMessage()));
                } catch (Exception e) {
                    LOG.error("Failed updating folder policy", e);
                    WopiFileHandler.sendJson(ctx, 500, new JsonObject()
                            .put("ok", false)
                            .put("error", "Opslaan van mapregels mislukt"));
                }
            }, () -> sendBusyJson(ctx)));
            if (reqContext != null) {
                reqContext.runOnContext(v -> readBody.run());
            } else {
                ctx.vertx().runOnContext(v -> readBody.run());
            }
        }, () -> sendBusyJson(ctx));
    }

    public void createInFolder(RoutingContext ctx) {
        if (!requireSameOriginCsrf(ctx)) {
            return;
        }
        Context reqContext = Vertx.currentContext();
        if (!ctx.request().isEnded()) {
            ctx.request().pause();
        }
        virtualThreads.execute(() -> {
            Optional<GatewayPrincipal> resolved = identityResolver.resolve(ctx);
            if (resolved.isEmpty()) {
                WopiFileHandler.sendJson(ctx, 401, new JsonObject().put("ok", false).put("error", "Authenticatie vereist"));
                return;
            }
            GatewayPrincipal user = resolved.get();
            ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());
            if (!identityResolver.canWrite(user)) {
                WopiFileHandler.sendJson(ctx, 403, new JsonObject()
                        .put("ok", false)
                        .put("error", "Gebruiker '" + user.userId() + "' heeft alleen-lezen rechten."));
                return;
            }
            Runnable readBody = () -> readJsonBody(ctx, body -> virtualThreads.execute(() -> {
                try {
                    DavPath folderPath = DavPath.of(body.getString("folder", "/"));
                    String type = body.getString("type", "file");
                    String rawName = body.getString("name", "").trim();
                    if (rawName.isEmpty() || rawName.contains("/") || rawName.contains("\\")) {
                        WopiFileHandler.sendJson(ctx, 400, new JsonObject()
                                .put("ok", false)
                                .put("error", "Geef een geldige naam op zonder '/' of '\\'."));
                        return;
                    }

                    DavPath targetPath = folderPath.resolve(rawName);
                    FilteringDavRepository repo = repositoryRegistry.active();
                    if ("folder".equalsIgnoreCase(type)) {
                        enforceRbacIfEnabled(user, folderPath, EcmCapability.NODE_MOVE_COPY, true);
                        Optional<NamingConventionRule.ConventionMatch> conv = repo.matchFolderConvention(folderPath, rawName);
                        DavCollection created = repo.createCollection(user, targetPath);
                        String msg = conv.isPresent()
                                ? "Map '" + created.displayName() + "' aangemaakt (" + conv.get().summary() + ")"
                                : "Map '" + created.displayName() + "' aangemaakt in " + folderPath.value();
                        WopiFileHandler.sendJson(ctx, 201, new JsonObject()
                                .put("ok", true)
                                .put("name", created.displayName())
                                .put("message", msg));
                    } else {
                        enforceRbacIfEnabled(user, targetPath, EcmCapability.DOC_CHECKOUT_CHECKIN, false);
                        Optional<NamingConventionRule.ConventionMatch> conv = repo.matchFileConvention(folderPath, rawName);
                        String effectiveName = conv.map(NamingConventionRule.ConventionMatch::cleanName).orElse(rawName);
                        String mime = MimeTypeResolver.resolve(null, effectiveName);
                        byte[] sample = ("Aangemaakt via ECM Gateway UI in " + folderPath.value() + "\n")
                                .getBytes(StandardCharsets.UTF_8);
                        DavDocument created = repo.putDocument(
                                user, targetPath, new ByteArrayInputStream(sample), sample.length, mime, null
                        );
                        List<String> metaTags = created.customProperties().entrySet().stream()
                                .filter(e -> !FolderWritePolicy.POLICY_NAMESPACE.equals(e.getKey().namespaceUri())
                                        && !FolderWritePolicy.INTERNAL_NAMESPACE.equals(e.getKey().namespaceUri()))
                                .map(e -> e.getKey().localName() + "=" + e.getValue())
                                .toList();
                        String msg = conv.isPresent()
                                ? "Bestand '" + created.displayName() + "' aangemaakt (" + conv.get().summary() + ")"
                                : "Bestand '" + created.displayName() + "' aangemaakt in " + folderPath.value();
                        if (!metaTags.isEmpty()) {
                            msg = msg + " — metadata: " + String.join(", ", metaTags);
                        }
                        WopiFileHandler.sendJson(ctx, 201, new JsonObject()
                                .put("ok", true)
                                .put("name", created.displayName())
                                .put("message", msg));
                    }
                } catch (DavException e) {
                    WopiFileHandler.sendJson(ctx, e.statusCode(), new JsonObject()
                            .put("ok", false)
                            .put("status", e.statusCode())
                            .put("error", e.getMessage()));
                } catch (Exception e) {
                    LOG.error("Failed creating item from /wopi/ui", e);
                    WopiFileHandler.sendJson(ctx, 500, new JsonObject()
                            .put("ok", false)
                            .put("error", "Aanmaken mislukt"));
                }
            }, () -> sendBusyJson(ctx)));
            if (reqContext != null) {
                reqContext.runOnContext(v -> readBody.run());
            } else {
                ctx.vertx().runOnContext(v -> readBody.run());
            }
        }, () -> sendBusyJson(ctx));
    }

    public void renderEditPage(RoutingContext ctx) {
        String fileId = ctx.pathParam("fileId");
        virtualThreads.execute(() -> {
            try {
                Optional<GatewayPrincipal> resolved = identityResolver.resolve(ctx);
                if (resolved.isEmpty()) {
                    WopiFileHandler.sendText(ctx, 401, "WOPI authentication required");
                    return;
                }
                GatewayPrincipal user = resolved.get();
                Optional<OidcSessionStore.OidcSession> oidcSession = identityResolver.resolveOidcSession(ctx);
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

                DavPath path = WopiFileIdCodec.decode(fileId);
                enforceRbacIfEnabled(user, path, EcmCapability.CONTENT_READ, false);
                boolean canWrite = resolveEffectiveWritePermission(user, path);

                FilteringDavRepository repo = repositoryRegistry.active();
                DavDocument doc = WopiFileHandler.requireDocument(repo, user, path);
                WopiTokenService.IssuedToken issued = tokenService.issue(
                        user, canWrite, path, oidcSession.map(OidcSessionStore.OidcSession::sessionId).orElse(null)
                );
                String actionUrl = RedirectUrlValidator.requireTrustedExternalUrl(
                        discoveryClient.resolveEditorUrlSrc(doc.displayName()),
                        wopiConfig.collaboraUrl(),
                        "Collabora WOPI editor form action"
                );
                String collaboraOrigin = RedirectUrlValidator.extractCspOrigin(wopiConfig.collaboraUrl());
                String editorCsp = "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                        + "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
                        + "frame-src " + collaboraOrigin + "; form-action " + collaboraOrigin;
                String html = uiPage.renderEditorHostPage(doc, user, canWrite, actionUrl, issued);
                sendHtml(ctx, 200, html, editorCsp);
            } catch (DavException e) {
                WopiFileHandler.sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("Failed launching Collabora editor for fileId={}", fileId, e);
                WopiFileHandler.sendText(ctx, 500, "Failed opening document");
            }
        }, () -> sendBusyText(ctx));
    }

    public void mintToken(RoutingContext ctx) {
        if (!requireSameOriginCsrf(ctx)) {
            return;
        }
        String rawPath = ctx.request().getParam("path");
        if (rawPath == null || rawPath.isBlank()) {
            WopiFileHandler.sendText(ctx, 400, "Missing query parameter 'path'");
            return;
        }
        DavPath path = DavPath.of(rawPath);

        virtualThreads.execute(() -> {
            try {
                Optional<GatewayPrincipal> resolved = identityResolver.resolve(ctx);
                if (resolved.isEmpty()) {
                    WopiFileHandler.sendText(ctx, 401, "Authentication required");
                    return;
                }
                GatewayPrincipal user = resolved.get();
                Optional<OidcSessionStore.OidcSession> oidcSession = identityResolver.resolveOidcSession(ctx);
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());

                // Verify document exists and caller can read it before minting a signed WOPI access token
                enforceRbacIfEnabled(user, path, EcmCapability.CONTENT_READ, false);
                FilteringDavRepository repo = repositoryRegistry.active();
                WopiFileHandler.requireDocument(repo, user, path);

                boolean canWrite = resolveEffectiveWritePermission(user, path);
                WopiTokenService.IssuedToken issued = tokenService.issue(
                        user, canWrite, path, oidcSession.map(OidcSessionStore.OidcSession::sessionId).orElse(null)
                );
                String hostBase = wopiConfig.hostUrl().endsWith("/")
                        ? wopiConfig.hostUrl().substring(0, wopiConfig.hostUrl().length() - 1)
                        : wopiConfig.hostUrl();

                JsonObject body = new JsonObject()
                        .put("file_id", issued.fileId())
                        .put("access_token", issued.accessToken())
                        .put("access_token_ttl", issued.accessTokenTtlMillis())
                        .put("user_id", user.userId())
                        .put("can_write", canWrite)
                        .put("wopi_src", hostBase + "/wopi/files/" + issued.fileId());
                WopiFileHandler.sendJson(ctx, 200, body);
            } catch (DavException e) {
                WopiFileHandler.sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("Failed minting WOPI token for {}", path, e);
                WopiFileHandler.sendText(ctx, 500, "Failed issuing WOPI token");
            }
        }, () -> sendBusyText(ctx));
    }

    public void validateMetadata(RoutingContext ctx) {
        String rawPath = ctx.request().getParam("path");
        if (rawPath == null || rawPath.isBlank()) {
            WopiFileHandler.sendText(ctx, 400, "Missing query parameter 'path' (e.g. /docs/sample.docx)");
            return;
        }
        DavPath docPath = DavPath.of(rawPath);
        virtualThreads.execute(() -> {
            try {
                // Fail-closed: NEVER call backend metadata validator with principal=null (service-account leak!)
                Optional<GatewayPrincipal> principal = identityResolver.resolve(ctx);
                if (principal.isEmpty()) {
                    WopiFileHandler.sendText(ctx, 401, "Authentication required");
                    return;
                }
                GatewayPrincipal user = principal.get();
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, user.userId());
                enforceRbacIfEnabled(user, docPath, EcmCapability.NODE_VIEW_META, false);

                Optional<DocumentMetadataValidator> validator = repositoryRegistry.activeMetadataValidator();
                if (validator.isEmpty()) {
                    WopiFileHandler.sendJson(ctx, 200, new JsonObject()
                            .put("backend", repositoryRegistry.active().backendName())
                            .put("supported", false)
                            .put("message", "No external metadata validator registered for active backend"));
                    return;
                }

                JsonObject result = VertxJsonBridge.toVertx(validator.get().validateDocument(user, docPath));
                result.put("caller", new JsonObject()
                        .put("userId", user.userId())
                        .put("displayName", user.displayName())
                        .put("roles", user.roles().stream().toList())
                        .put("groups", user.groups().stream().toList())
                        .put("canWrite", resolveEffectiveWritePermission(user, docPath)));
                WopiFileHandler.sendJson(ctx, 200, result);
            } catch (DavException e) {
                WopiFileHandler.sendText(ctx, e.statusCode(), e.getMessage());
            } catch (Exception e) {
                LOG.error("Metadata validation failed for {}", docPath, e);
                WopiFileHandler.sendText(ctx, 500, "Metadata validation failed");
            }
        }, () -> sendBusyText(ctx));
    }

    private boolean resolveEffectiveWritePermission(GatewayPrincipal user, DavPath path) {
        boolean baseCanWrite = identityResolver.canWrite(user);
        if (!baseCanWrite) {
            return false;
        }
        if (gatewayConfig != null && gatewayConfig.rbac() != null && gatewayConfig.rbac().enforce()) {
            EffectivePermissions perms = permissionEvaluator.evaluate(user, path);
            if (perms.aclConfiguredOnHierarchy() || gatewayConfig.rbac().denyByDefault()) {
                return perms.allows(EcmCapability.DOC_CHECKOUT_CHECKIN, false)
                        || perms.allows(EcmCapability.DOC_VERSION_MANAGE, false);
            }
        }
        return true;
    }

    private void enforceRbacIfEnabled(GatewayPrincipal user, DavPath path, EcmCapability cap, boolean isCollection) {
        if (gatewayConfig == null || gatewayConfig.rbac() == null || !gatewayConfig.rbac().enforce()) {
            return;
        }
        EffectivePermissions perms = permissionEvaluator.evaluate(user, path);
        if ((perms.aclConfiguredOnHierarchy() || gatewayConfig.rbac().denyByDefault())
                && !perms.allows(cap, isCollection)) {
            throw DavException.forbidden("Geen recht voor " + cap.label() + " op " + path.value());
        }
    }

    private static void readJsonBody(RoutingContext ctx, java.util.function.Consumer<JsonObject> onJson) {
        if (ctx.request().isEnded()) {
            onJson.accept(new JsonObject());
            return;
        }
        Buffer acc = Buffer.buffer();
        AtomicBoolean overflowed = new AtomicBoolean(false);
        ctx.request()
                .exceptionHandler(err -> WopiFileHandler.sendJson(ctx, 400, new JsonObject()
                        .put("ok", false).put("error", "Kon request-body niet lezen")))
                .handler(chunk -> {
                    if (overflowed.get()) {
                        return;
                    }
                    if (acc.length() + chunk.length() > MAX_UI_JSON_BYTES) {
                        overflowed.set(true);
                        ctx.request().pause();
                        WopiFileHandler.sendJson(ctx, 413, new JsonObject()
                                .put("ok", false)
                                .put("error", "JSON-body overschrijdt limiet van " + MAX_UI_JSON_BYTES + " bytes"));
                        return;
                    }
                    acc.appendBuffer(chunk);
                })
                .endHandler(v -> {
                    if (overflowed.get()) {
                        return;
                    }
                    try {
                        JsonObject obj = acc.length() == 0
                                ? new JsonObject()
                                : new JsonObject(acc.toString(StandardCharsets.UTF_8));
                        onJson.accept(obj);
                    } catch (Exception e) {
                        WopiFileHandler.sendJson(ctx, 400, new JsonObject()
                                .put("ok", false).put("error", "Ongeldige JSON-body"));
                    }
                })
                .resume();
    }

    private boolean requireSameOriginCsrf(RoutingContext ctx) {
        boolean trustForwarded = gatewayConfig != null && gatewayConfig.security() != null
                && gatewayConfig.security().trustForwardedHeaders();
        if (RedirectUrlValidator.isSameOriginBrowserRequest(ctx, trustForwarded)) {
            return true;
        }
        alertEmitter.emit(
                SecurityAlertEmitter.AlertType.CSRF_ORIGIN_MISMATCH,
                SecurityAlertEmitter.Severity.HIGH,
                ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP),
                ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                ctx.request().method().name(),
                ctx.request().path(),
                "Blocked cross-origin browser POST (Origin=" + ctx.request().getHeader("Origin")
                        + ", Referer=" + ctx.request().getHeader("Referer") + ")"
        );
        WopiFileHandler.sendJson(ctx, 403, new JsonObject()
                .put("ok", false)
                .put("error", "Cross-origin verzoek geweigerd (CSRF-bescherming)."));
        return false;
    }

    private static void sendBusyText(RoutingContext ctx) {
        if (!ctx.response().ended() && !ctx.response().headWritten()) {
            ctx.response().putHeader("Retry-After", "2");
            WopiFileHandler.sendText(ctx, 503, "Gateway busy: retry shortly");
        }
    }

    private static void sendBusyJson(RoutingContext ctx) {
        if (!ctx.response().ended() && !ctx.response().headWritten()) {
            ctx.response().putHeader("Retry-After", "2");
            WopiFileHandler.sendJson(ctx, 503, new JsonObject()
                    .put("ok", false).put("error", "Gateway busy: retry shortly"));
        }
    }

    private static void sendHtml(RoutingContext ctx, int status, String html, String csp) {
        if (ctx.response().ended() || ctx.response().headWritten()) {
            return;
        }
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "text/html; charset=utf-8")
                .putHeader("Content-Security-Policy", csp)
                .putHeader("Content-Length", String.valueOf(bytes.length))
                .end(Buffer.buffer(bytes));
    }
}
