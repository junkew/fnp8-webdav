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
 * {@code /callback}, {@code /logout}) with automatic {@code Secure} cookie enforcement over HTTPS.
 */
@ApplicationScoped
public class WopiOidcHandler {

    private static final Logger LOG = LoggerFactory.getLogger(WopiOidcHandler.class);
    private static final String RETURN_TO_COOKIE = "FNP8_OIDC_RETURN";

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
        virtualThreads.execute(() -> {
            try {
                String redirectUrl = oidcClient.createLoginRedirectUrl();
                var resp = ctx.response();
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
                WopiFileHandler.sendText(ctx, 502, "Cannot reach OIDC provider: " + e.getMessage());
            }
        });
    }

    public void callback(RoutingContext ctx) {
        String error = ctx.request().getParam("error");
        if (error != null && !error.isBlank()) {
            String desc = ctx.request().getParam("error_description");
            WopiFileHandler.sendText(ctx, 401, "OIDC login denied: " + error + (desc != null ? " (" + desc + ")" : ""));
            return;
        }
        String code = ctx.request().getParam("code");
        String state = ctx.request().getParam("state");
        boolean secure = TransportSecurityFilter.isSecureRequest(ctx, gatewayConfig.security().trustForwardedHeaders());
        Cookie returnCookie = ctx.request().getCookie(RETURN_TO_COOKIE);
        boolean returnToPortal = returnCookie != null && "portal".equalsIgnoreCase(returnCookie.getValue());

        virtualThreads.execute(() -> {
            try {
                OidcSessionStore.OidcSession session = oidcClient.completeCallback(code, state);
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
                var resp = ctx.response().addCookie(cookie);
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
                LOG.error("OIDC callback failed", e);
                WopiFileHandler.sendText(ctx, 401, "OIDC callback failed: " + e.getMessage());
            }
        });
    }

    public void logout(RoutingContext ctx) {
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
                        "GET",
                        "/wopi/oidc/logout",
                        e.getMessage()
                );
                WopiFileHandler.sendText(ctx, 400, "Blocked unsafe logout redirect: " + e.getMessage());
            }
        });
    }
}
