package nl.ecm.gateway.security;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;

import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Resolves the {@link GatewayPrincipal} for WebDAV requests.
 *
 * <ul>
 *   <li>{@code basic-passthrough} (production default): requires HTTP Basic Auth and forwards
 *       credentials to the ECM backend.</li>
 *   <li>{@code service-account} (development only): allows unauthenticated local Windows Explorer /
 *       Office mounting using the configured technical account.</li>
 * </ul>
 */
@ApplicationScoped
public class WebDavAuthFilter {

    public static final String CTX_PRINCIPAL = "gateway.principal";
    public static final String CTX_PRINCIPAL_NAME = "gateway.principal.name";

    @Inject
    GatewayConfig config;

    public void handle(RoutingContext ctx) {
        String mode = config.webdav().authMode() == null
                ? "basic-passthrough"
                : config.webdav().authMode().trim().toLowerCase(Locale.ROOT);

        if ("basic-passthrough".equals(mode)) {
            GatewayPrincipal parsed = parseBasicHeader(ctx.request().getHeader("Authorization"));
            if (parsed == null) {
                ctx.response()
                        .setStatusCode(401)
                        .putHeader("WWW-Authenticate", "Basic realm=\"" + config.webdav().basicRealm() + "\", charset=\"UTF-8\"")
                        .end("Authentication required");
                return;
            }
            ctx.put(CTX_PRINCIPAL, parsed);
            ctx.put(CTX_PRINCIPAL_NAME, parsed.userId());
            ctx.next();
            return;
        }

        // Dev-only: service-account mode (optional Basic header recorded for audit visibility)
        GatewayPrincipal basic = parseBasicHeader(ctx.request().getHeader("Authorization"));
        GatewayPrincipal principal = basic != null
                ? GatewayPrincipal.serviceAccount(basic.userId() + "(svc)")
                : GatewayPrincipal.serviceAccount("service-account");
        ctx.put(CTX_PRINCIPAL, principal);
        ctx.put(CTX_PRINCIPAL_NAME, principal.userId());
        ctx.next();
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
            return GatewayPrincipal.basic(decoded.substring(0, colon), decoded.substring(colon + 1));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
