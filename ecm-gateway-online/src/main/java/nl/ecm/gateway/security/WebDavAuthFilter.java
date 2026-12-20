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
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;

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

        // 1. Active OIDC session cookie (passwordless SSO for browser & MS Office FBA)
        Optional<GatewayPrincipal> cookiePrincipal = resolveOidcCookie(ctx);
        if (cookiePrincipal.isPresent()) {
            attachAndContinue(ctx, cookiePrincipal.get());
            return;
        }

        // 2. Authorization: Bearer <jwt> (passwordless token auth verified via Keycloak JWKS)
        if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            String jwt = authHeader.substring(7).trim();
            verifyJwtAsync(ctx, jwt, mode);
            return;
        }

        // 3. Windows Mini-Redirector carrying a scoped JWT inside Basic password (user:<jwt>)
        GatewayPrincipal basic = parseBasicHeader(authHeader);
        if (basic != null && looksLikeJwt(basic.delegatedPassword())) {
            verifyJwtAsync(ctx, basic.delegatedPassword(), mode);
            return;
        }

        if ("oidc-token".equals(mode) || "oidc".equals(mode)) {
            // Advertise Bearer (REST/OIDC clients), Basic (so Windows Explorer MiniRedir shows a prompt
            // where the user pastes their short-lived Keycloak JWT as password; plain passwords are
            // strictly rejected), and MS-OFBA (so MS Office opens Keycloak SSO).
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

        // Dev-only: service-account mode (optional Basic header recorded for audit visibility)
        GatewayPrincipal principal = basic != null
                ? GatewayPrincipal.serviceAccount(basic.userId() + "(svc)")
                : GatewayPrincipal.serviceAccount("service-account");
        attachAndContinue(ctx, principal);
    }

    private void verifyJwtAsync(RoutingContext ctx, String jwt, String mode) {
        virtualThreads.execute(() -> {
            Optional<GatewayPrincipal> verified = oidcClient.verifyBearerToken(jwt);
            if (verified.isPresent()) {
                attachAndContinue(ctx, verified.get());
                return;
            }
            if ("service-account".equals(mode)) {
                attachAndContinue(ctx, GatewayPrincipal.serviceAccount("service-account"));
                return;
            }
            ctx.response()
                    .setStatusCode(401)
                    .putHeader("WWW-Authenticate",
                            "Bearer realm=\"" + config.webdav().basicRealm() + "\", error=\"invalid_token\"")
                    .end("Invalid or expired OIDC Bearer token");
        });
    }

    private Optional<GatewayPrincipal> resolveOidcCookie(RoutingContext ctx) {
        Cookie cookie = ctx.request().getCookie(KeycloakOidcClient.SESSION_COOKIE);
        if (cookie == null || cookie.getValue() == null || cookie.getValue().isBlank()) {
            return Optional.empty();
        }
        return oidcClient.findSession(cookie.getValue()).map(OidcSessionStore.OidcSession::principal);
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
