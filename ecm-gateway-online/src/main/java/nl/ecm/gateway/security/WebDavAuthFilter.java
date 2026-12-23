package nl.ecm.gateway.security;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;
import java.util.Optional;

import io.vertx.core.http.Cookie;
import io.vertx.core.http.HttpMethod;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Resolves the {@link GatewayPrincipal} for WebDAV requests with first-class passwordless token support.
 *
 * <ul>
 *   <li>{@code oidc-token} (recommended zero-password enterprise mode): accepts cryptographically
 *       verified {@code Authorization: Bearer <jwt>}, an active OIDC browser session cookie
 *       ({@code ECM_WOPI_SID}), or a Windows Mini-Redirector Basic header whose password field carries
 *       a verified Keycloak JWT (never storing or forwarding user passwords).</li>
 *   <li>{@code basic-passthrough} (legacy default): prefers verified Bearer/OIDC tokens when present,
 *       otherwise requires HTTP Basic Auth.</li>
 *   <li>{@code service-account} (development only): allows unauthenticated local Windows Explorer /
 *       Office mounting using the configured technical account (or verified Bearer token if sent).</li>
 * </ul>
 */
@ApplicationScoped
public class WebDavAuthFilter {

    private static final Logger LOG = LoggerFactory.getLogger(WebDavAuthFilter.class);
    public static final String CTX_PRINCIPAL = "gateway.principal";
    public static final String CTX_PRINCIPAL_NAME = "gateway.principal.name";

    @Inject
    GatewayConfig config;

    @Inject
    KeycloakOidcClient oidcClient;

    @Inject
    VirtualThreadExecutor virtualThreads;

    public void handle(RoutingContext ctx) {
        String mode = config.webdav().authMode() == null
                ? "basic-passthrough"
                : config.webdav().authMode().trim().toLowerCase(Locale.ROOT);

        String authHeader = ctx.request().getHeader("Authorization");

        // 0. Allow unauthenticated WebDAV OPTIONS capability discovery (DAV: 1, 2 / MS-Author-Via: DAV)
        // without touching any ECM repository data — required by Windows WebClient (MRxDAV) before it
        // proceeds to authenticated PROPFIND / credential submission.
        if (ctx.request().method() == HttpMethod.OPTIONS && (authHeader == null || authHeader.isBlank())) {
            attachAndContinue(ctx, GatewayPrincipal.serviceAccount("anonymous-options"));
            return;
        }

        // 1. Explicit Authorization: Bearer <jwt> (takes precedence over ambient cookies)
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String jwt = authHeader.substring(7).trim();
            verifyJwtAsync(ctx, jwt, mode);
            return;
        }

        // 2. Active OIDC session cookie (offloaded to virtual thread to avoid event-loop JDBC blocking)
        Cookie cookie = ctx.request().getCookie(KeycloakOidcClient.SESSION_COOKIE);
        if (cookie != null && cookie.getValue() != null && !cookie.getValue().isBlank()) {
            resolveOidcCookieAsync(ctx, cookie.getValue(), authHeader, mode);
            return;
        }

        continueAfterCookieCheck(ctx, authHeader, mode);
    }

    private void resolveOidcCookieAsync(RoutingContext ctx, String sessionId, String authHeader, String mode) {
        ctx.request().pause();
        virtualThreads.execute(() -> {
            Optional<GatewayPrincipal> cookiePrincipal = oidcClient.findSession(sessionId)
                    .map(OidcSessionStore.OidcSession::principal);
            ctx.vertx().runOnContext(v -> {
                if (cookiePrincipal.isPresent()) {
                    attachAndContinue(ctx, cookiePrincipal.get());
                } else {
                    continueAfterCookieCheck(ctx, authHeader, mode);
                }
            });
        }, () -> sendBusy(ctx));
    }

    private void continueAfterCookieCheck(RoutingContext ctx, String authHeader, String mode) {
        // 3. Windows Mini-Redirector carrying a scoped JWT inside Basic password (user:<jwt>)
        GatewayPrincipal basic = parseBasicHeader(authHeader);
        if (basic != null && looksLikeJwt(basic.delegatedPassword())) {
            verifyJwtAsync(ctx, basic.delegatedPassword(), mode);
            return;
        }

        if ("oidc-token".equals(mode) || "oidc".equals(mode)) {
            var resp = ctx.response().setStatusCode(401);
            resp.headers()
                    .add("WWW-Authenticate", "Bearer realm=\"" + config.webdav().basicRealm() + "\", error=\"invalid_token\"")
                    .add("WWW-Authenticate", "Basic realm=\"" + config.webdav().basicRealm() + "\"")
                    .add("X-FORMS_BASED_AUTH_REQUIRED", "t")
                    .add("X-FORMS_BASED_AUTH_RETURN_URL", "/wopi/oidc/login");
            resp.end("OIDC Bearer token or SSO session required (plain passwords are disabled; paste your Keycloak JWT token)");
            return;
        }

        if ("basic-passthrough".equals(mode)) {
            if (basic == null || basic.delegatedPassword() == null || basic.delegatedPassword().isBlank()) {
                // Note: omit RFC 7617 ", charset=\"UTF-8\"" because Windows WebClient (MRxDAV)
                // fails to answer Basic challenges that include a charset parameter.
                ctx.response()
                        .setStatusCode(401)
                        .putHeader("WWW-Authenticate", "Basic realm=\"" + config.webdav().basicRealm() + "\"")
                        .putHeader("MS-Author-Via", "DAV")
                        .end("Authentication required");
                return;
            }
            attachAndContinue(ctx, basic);
            return;
        }

        // Dev/test-only: explicit service-account mode; fail CLOSED for unknown modes or production!
        if ("service-account".equals(mode) && !RuntimeMode.current().isProduction()) {
            GatewayPrincipal principal = basic != null
                    ? GatewayPrincipal.serviceAccount(basic.userId() + "(svc)")
                    : GatewayPrincipal.serviceAccount("service-account");
            attachAndContinue(ctx, principal);
            return;
        }

        LOG.error("Refusing WebDAV request due to unsupported or forbidden gateway.webdav.auth-mode='{}' (runtimeMode={})",
                mode, RuntimeMode.current());
        ctx.response()
                .setStatusCode(500)
                .putHeader("Content-Type", "text/plain; charset=utf-8")
                .end("Server authentication mode misconfiguration");
    }

    private void verifyJwtAsync(RoutingContext ctx, String jwt, String mode) {
        ctx.request().pause();
        virtualThreads.execute(() -> {
            Optional<GatewayPrincipal> verified = oidcClient.verifyBearerToken(jwt);
            ctx.vertx().runOnContext(v -> {
                if (verified.isPresent()) {
                    attachAndContinue(ctx, verified.get());
                    return;
                }
                if ("service-account".equals(mode) && !RuntimeMode.current().isProduction()) {
                    attachAndContinue(ctx, GatewayPrincipal.serviceAccount("service-account"));
                    return;
                }
                ctx.response()
                        .setStatusCode(401)
                        .putHeader("WWW-Authenticate",
                                "Bearer realm=\"" + config.webdav().basicRealm() + "\", error=\"invalid_token\"")
                        .end("Invalid or expired OIDC Bearer token");
            });
        }, () -> sendBusy(ctx));
    }

    private static void sendBusy(RoutingContext ctx) {
        ctx.vertx().runOnContext(v -> {
            if (!ctx.response().ended() && !ctx.response().headWritten()) {
                ctx.response()
                        .setStatusCode(503)
                        .putHeader("Retry-After", "2")
                        .end("Gateway busy: authentication concurrency limit reached");
            }
        });
    }

    private static void attachAndContinue(RoutingContext ctx, GatewayPrincipal principal) {
        ctx.put(CTX_PRINCIPAL, principal);
        ctx.put(CTX_PRINCIPAL_NAME, principal.userId());
        ctx.next();
    }

    private static boolean looksLikeJwt(String candidate) {
        if (candidate == null || candidate.length() < 30) {
            return false;
        }
        int firstDot = candidate.indexOf('.');
        int secondDot = firstDot > 0 ? candidate.indexOf('.', firstDot + 1) : -1;
        return firstDot > 4 && secondDot > firstDot + 4 && candidate.indexOf('.', secondDot + 1) < 0;
    }

    private static GatewayPrincipal parseBasicHeader(String header) {
        if (header == null || !header.regionMatches(true, 0, "Basic ", 0, 6)) {
            return null;
        }
        try {
            String token = header.substring(6).trim();
            String decoded = new String(Base64.getDecoder().decode(token), StandardCharsets.UTF_8);
            int colon = decoded.indexOf(':');
            if (colon <= 0) {
                return null;
            }
            String rawUser = decoded.substring(0, colon);
            String password = decoded.substring(colon + 1);
            // Windows Explorer's credential dialog sometimes prepends "COMPUTERNAME\\" or ".\\"
            int backslash = rawUser.lastIndexOf('\\');
            String cleanUser = backslash >= 0 && backslash + 1 < rawUser.length()
                    ? rawUser.substring(backslash + 1)
                    : rawUser;
            return GatewayPrincipal.basic(cleanUser, password);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
