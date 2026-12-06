package nl.fnp8.webdav.security;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.spi.DavPrincipal;

/**
 * Resolves the {@link DavPrincipal} for each WebDAV request.
 *
 * <ul>
 *   <li>{@code service-account}: allows unauthenticated local testing (e.g. Windows Explorer over HTTP)
 *       using the configured FileNet service account from {@code filenet.properties}.</li>
 *   <li>{@code basic-passthrough}: requires HTTP Basic Auth and forwards username/password to FileNet
 *       {@code UserContext.createSubject(...)}.</li>
 * </ul>
 */
@ApplicationScoped
public class WebDavAuthFilter {

    public static final String CTX_PRINCIPAL = "webdav.principal";
    public static final String CTX_PRINCIPAL_NAME = "webdav.principal.name";

    @Inject
    WebDavConfig config;

    public void handle(RoutingContext ctx) {
        String mode = config.authMode() == null ? "service-account" : config.authMode().trim().toLowerCase();

        if ("basic-passthrough".equals(mode)) {
            String auth = ctx.request().getHeader("Authorization");
            DavPrincipal parsed = parseBasicHeader(auth);
            if (parsed == null) {
                ctx.response()
                        .setStatusCode(401)
                        .putHeader("WWW-Authenticate", "Basic realm=\"" + config.basicRealm() + "\", charset=\"UTF-8\"")
                        .end("Authentication required");
                return;
            }
            ctx.put(CTX_PRINCIPAL, parsed);
            ctx.put(CTX_PRINCIPAL_NAME, parsed.username());
            ctx.next();
            return;
        }

        // Default: service-account mode (optional Basic header still recorded for audit visibility)
        DavPrincipal basic = parseBasicHeader(ctx.request().getHeader("Authorization"));
        DavPrincipal principal = basic != null
                ? DavPrincipal.serviceAccount(basic.username() + "(svc)")
                : DavPrincipal.serviceAccount("service-account");
        ctx.put(CTX_PRINCIPAL, principal);
        ctx.put(CTX_PRINCIPAL_NAME, principal.username());
        ctx.next();
    }

    private static DavPrincipal parseBasicHeader(String header) {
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
            String user = decoded.substring(0, colon);
            String pass = decoded.substring(colon + 1);
            return DavPrincipal.basic(user, pass);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
