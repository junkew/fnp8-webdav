package nl.ecm.gateway.protocol.wopi;

import io.vertx.core.http.Cookie;
import io.vertx.core.http.CookieSameSite;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.TransportSecurityFilter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;
import org.jboss.logging.Logger;

/**
 * Handles the WOPI browser OIDC Authorization Code Flow endpoints ({@code /wopi/oidc/login},
 * {@code /callback}, {@code /logout}) with automatic {@code Secure} cookie enforcement over HTTPS.
 */
@ApplicationScoped
public class WopiOidcHandler {

    private static final Logger LOG = Logger.getLogger(WopiOidcHandler.class);

    @Inject
    KeycloakOidcClient oidcClient;

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    SecurityAlertEmitter alertEmitter;

    @Inject
    VirtualThreadExecutor virtualThreads;

    public void login(RoutingContext ctx) {
        if (!oidcClient.isConfigured()) {
            WopiFileHandler.sendText(ctx, 400, "OIDC is not configured (set wopi.oidc-issuer and wopi.oidc-client-id)");
            return;
        }
        virtualThreads.execute(() -> {
            try {
                String redirectUrl = oidcClient.createLoginRedirectUrl();
                ctx.response()
                        .setStatusCode(302)
                        .putHeader("Location", redirectUrl)
                        .end();
            } catch (Exception e) {
                LOG.errorf(e, "Failed starting OIDC login");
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

        virtualThreads.execute(() -> {
            try {
                OidcSessionStore.OidcSession session = oidcClient.completeCallback(code, state);
                ctx.put(WebDavAuthFilter.CTX_PRINCIPAL_NAME, session.principal().userId());
                Cookie cookie = Cookie.cookie(KeycloakOidcClient.SESSION_COOKIE, session.sessionId())
                        .setPath("/wopi")
                        .setHttpOnly(true)
                        .setSameSite(CookieSameSite.LAX)
                        .setSecure(secure);
                ctx.response()
                        .addCookie(cookie)
                        .setStatusCode(302)
                        .putHeader("Location", "/wopi/ui")
                        .end();
            } catch (Exception e) {
                LOG.errorf(e, "OIDC callback failed");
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
                        .setPath("/wopi")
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
