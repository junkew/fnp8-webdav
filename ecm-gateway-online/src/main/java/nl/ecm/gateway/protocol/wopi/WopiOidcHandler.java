package nl.ecm.gateway.protocol.wopi;

import io.vertx.core.http.Cookie;
import io.vertx.core.http.CookieSameSite;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.RedirectUrlValidator;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.TransportSecurityFilter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Handles the WOPI browser OIDC Authorization Code Flow endpoints ({@code /wopi/oidc/login},
 * {@code /callback}, {@code /logout}) with PKCE, browser-bound state cookies (preventing Login CSRF),
 * and Same-Origin Logout CSRF validation.
 */
@ApplicationScoped
public class WopiOidcHandler {

    private static final Logger LOG = LoggerFactory.getLogger(WopiOidcHandler.class);
    private static final String RETURN_TO_COOKIE = "FNP8_OIDC_RETURN";
    private static final String STATE_BINDING_COOKIE = "FNP8_OIDC_STATE";

    @Inject
    KeycloakOidcClient oidcClient;

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    WopiConfig wopiConfig;

    @Inject
    SecurityAlertEmitter alertEmitter;

    @Inject
    VirtualThreadExecutor virtualThreads;

    public void login(RoutingContext ctx) {
        if (!oidcClient.isConfigured()) {
            WopiFileHandler.sendText(ctx, 400, "OIDC is not configured (set wopi.oidc-issuer and wopi.oidc-client-id)");
            return;
        }
        String returnTo = ctx.request().getParam("returnTo");
        boolean secure = TransportSecurityFilter.isSecureRequest(ctx, gatewayConfig.security().trustForwardedHeaders());
        String browserBinding = KeycloakOidcClient.generateRandomToken(24);
        virtualThreads.execute(() -> {
            try {
                String redirectUrl = oidcClient.createLoginRedirectUrl(browserBinding);
                var resp = ctx.response();
                resp.addCookie(Cookie.cookie(STATE_BINDING_COOKIE, browserBinding)
                        .setPath("/wopi/oidc")
                        .setMaxAge(600)
                        .setHttpOnly(true)
                        .setSameSite(CookieSameSite.LAX)
                        .setSecure(secure));
                if ("portal".equalsIgnoreCase(returnTo)) {
                    resp.addCookie(Cookie.cookie(RETURN_TO_COOKIE, "portal")
                            .setPath("/")
                            .setMaxAge(600)
                            .setHttpOnly(true)
                            .setSameSite(CookieSameSite.LAX)
                            .setSecure(secure));
                }
                resp.setStatusCode(302)
                        .putHeader("Location", redirectUrl)
                        .end();
            } catch (Exception e) {
                LOG.error("Failed starting OIDC login", e);
                WopiFileHandler.sendText(ctx, 502, "Cannot reach OIDC provider");
            }
        }, () -> sendBusy(ctx));
    }

    public void callback(RoutingContext ctx) {
        String error = ctx.request().getParam("error");
        if (error != null && !error.isBlank()) {
            LOG.warn("OIDC login denied by IdP: error={}", error);
            WopiFileHandler.sendText(ctx, 401, "OIDC login denied by identity provider");
            return;
        }
        String code = ctx.request().getParam("code");
        String state = ctx.request().getParam("state");
        boolean secure = TransportSecurityFilter.isSecureRequest(ctx, gatewayConfig.security().trustForwardedHeaders());
        Cookie returnCookie = ctx.request().getCookie(RETURN_TO_COOKIE);
        boolean returnToPortal = returnCookie != null && "portal".equalsIgnoreCase(returnCookie.getValue());
        Cookie bindingCookie = ctx.request().getCookie(STATE_BINDING_COOKIE);
        String bindingToken = bindingCookie != null ? bindingCookie.getValue() : null;

        virtualThreads.execute(() -> {
            try {
                OidcSessionStore.OidcSession session = oidcClient.completeCallback(code, state, bindingToken);
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, session.principal().userId());
                Cookie cookie = Cookie.cookie(KeycloakOidcClient.SESSION_COOKIE, session.sessionId())
                        .setPath("/")
                        .setHttpOnly(true)
                        .setSameSite(CookieSameSite.LAX)
                        .setSecure(secure);
                String targetLocation = "/wopi/ui";
                if (returnToPortal) {
                    targetLocation = RedirectUrlValidator.requireSafeRedirect(
                            wopiConfig.oidcPostLogoutRedirectUri(),
                            "wopi.oidc-post-logout-redirect-uri",
                            wopiConfig.oidcPostLogoutRedirectUri()
                    );
                }
                var resp = ctx.response()
                        .addCookie(cookie)
                        .addCookie(Cookie.cookie(STATE_BINDING_COOKIE, "")
                                .setPath("/wopi/oidc")
                                .setMaxAge(0)
                                .setHttpOnly(true)
                                .setSameSite(CookieSameSite.LAX)
                                .setSecure(secure));
                if (returnCookie != null) {
                    resp.addCookie(Cookie.cookie(RETURN_TO_COOKIE, "")
                            .setPath("/")
                            .setMaxAge(0)
                            .setHttpOnly(true)
                            .setSameSite(CookieSameSite.LAX)
                            .setSecure(secure));
                }
                resp.setStatusCode(302)
                        .putHeader("Location", targetLocation)
                        .end();
            } catch (Exception e) {
                LOG.warn("OIDC callback failed: {}", e.getMessage());
                WopiFileHandler.sendText(ctx, 401, "OIDC authentication failed");
            }
        }, () -> sendBusy(ctx));
    }

    public void logout(RoutingContext ctx) {
        // Guard against cross-site Logout CSRF (<img src=".../wopi/oidc/logout">)
        String origin = ctx.request().getHeader("Origin");
        String referer = ctx.request().getHeader("Referer");
        boolean hasOriginOrRef = (origin != null && !origin.isBlank()) || (referer != null && !referer.isBlank());
        if (hasOriginOrRef) {
            boolean trusted = RedirectUrlValidator.isSameOriginBrowserRequest(
                    ctx, gatewayConfig.security().trustForwardedHeaders()
            );
            if (!trusted) {
                // Also allow logout initiated from the trusted post-logout portal origin
                String candidate = origin != null && !origin.isBlank() ? origin : referer;
                try {
                    RedirectUrlValidator.requireTrustedExternalUrl(
                            candidate, wopiConfig.oidcPostLogoutRedirectUri(), "OIDC logout origin"
                    );
                    trusted = true;
                } catch (Exception ignored) {
                }
            }
            if (!trusted) {
                alertEmitter.emit(
                        SecurityAlertEmitter.AlertType.CSRF_ORIGIN_MISMATCH,
                        SecurityAlertEmitter.Severity.MEDIUM,
                        ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP),
                        ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                        ctx.request().method().name(),
                        "/wopi/oidc/logout",
                        "Blocked cross-origin logout CSRF attempt"
                );
                WopiFileHandler.sendText(ctx, 403, "Cross-origin logout request rejected");
                return;
            }
        }

        Cookie existing = ctx.request().getCookie(KeycloakOidcClient.SESSION_COOKIE);
        String sid = existing != null ? existing.getValue() : null;
        boolean secure = TransportSecurityFilter.isSecureRequest(ctx, gatewayConfig.security().trustForwardedHeaders());

        virtualThreads.execute(() -> {
            try {
                String logoutUrl = oidcClient.logout(sid);
                Cookie clear = Cookie.cookie(KeycloakOidcClient.SESSION_COOKIE, "")
                        .setPath("/")
                        .setMaxAge(0)
                        .setHttpOnly(true)
                        .setSameSite(CookieSameSite.LAX)
                        .setSecure(secure);
                ctx.response()
                        .addCookie(clear)
                        .setStatusCode(302)
                        .putHeader("Location", logoutUrl)
                        .end();
            } catch (Exception e) {
                alertEmitter.emit(
                        SecurityAlertEmitter.AlertType.OPEN_REDIRECT_BLOCKED,
                        SecurityAlertEmitter.Severity.HIGH,
                        ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP),
                        ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                        ctx.request().method().name(),
                        "/wopi/oidc/logout",
                        e.getMessage()
                );
                WopiFileHandler.sendText(ctx, 400, "Blocked unsafe logout redirect");
            }
        }, () -> sendBusy(ctx));
    }

    private static void sendBusy(RoutingContext ctx) {
        if (!ctx.response().ended() && !ctx.response().headWritten()) {
            ctx.response().putHeader("Retry-After", "2");
            WopiFileHandler.sendText(ctx, 503, "Gateway busy: retry shortly");
        }
    }
}
