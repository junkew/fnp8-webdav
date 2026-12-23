package nl.ecm.gateway.security;

import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;

/**
 * Enforces HTTPS transport security outside development (honoring {@code X-Forwarded-Proto: https}
 * only when {@code gateway.security.trust-forwarded-headers=true}), rejects unencoded URL fragments
 * ({@code #...}) and null bytes at the edge, and applies baseline HTTP security headers.
 */
@ApplicationScoped
public class TransportSecurityFilter {

    @Inject
    GatewayConfig config;

    @Inject
    SecurityAlertEmitter alertEmitter;

    private volatile Boolean requireHttpsOverride;
    private volatile Boolean trustForwardedHeadersOverride;

    public void setRequireHttpsOverride(Boolean override) {
        this.requireHttpsOverride = override;
    }

    public void setTrustForwardedHeadersOverride(Boolean override) {
        this.trustForwardedHeadersOverride = override;
    }

    void register(@Observes Router router) {
        router.route("/*").order(-1100).handler(this::handle);
    }

    public void handle(RoutingContext ctx) {
        String path = ctx.request().path();
        if (path != null && ("/q/health".equals(path) || path.startsWith("/q/health/"))) {
            ctx.next();
            return;
        }

        boolean trustForwarded = trustForwardedHeadersOverride != null
                ? trustForwardedHeadersOverride
                : config.security().trustForwardedHeaders();
        String remoteIp = RateLimitAndAbuseFilter.resolveClientIp(ctx, trustForwarded);

        String rawUri = ctx.request().uri();
        if (RedirectUrlValidator.containsFragmentOrNull(rawUri)) {
            alertEmitter.emit(
                    SecurityAlertEmitter.AlertType.URL_FRAGMENT_REJECTED,
                    SecurityAlertEmitter.Severity.MEDIUM,
                    remoteIp,
                    null,
                    ctx.request().method().name(),
                    path,
                    "Rejected request URI containing URL fragment (#) or null byte"
            );
            ctx.response()
                    .setStatusCode(400)
                    .putHeader("Content-Type", "text/plain; charset=utf-8")
                    .end("Bad Request: URL fragments (#...) and null bytes are not permitted.");
            return;
        }

        boolean secure = isSecureRequest(ctx, trustForwarded);
        boolean requireHttps = requireHttpsOverride != null ? requireHttpsOverride : config.security().requireHttps();

        if (requireHttps && !secure) {
            ctx.response()
                    .setStatusCode(426)
                    .putHeader("Content-Type", "text/plain; charset=utf-8")
                    .putHeader("Upgrade", "TLS/1.3, HTTP/1.1")
                    .end("HTTPS is required by gateway.security.require-https");
            return;
        }

        ctx.response()
                .putHeader("X-Content-Type-Options", "nosniff")
                .putHeader("X-Frame-Options", "DENY")
                .putHeader("Referrer-Policy", "no-referrer")
                .putHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
        if (secure) {
            ctx.response().putHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        }
        ctx.next();
    }

    public static boolean isSecureRequest(RoutingContext ctx) {
        // Fail-safe: never trust X-Forwarded-Proto unless explicitly opted-in via overload
        return isSecureRequest(ctx, false);
    }

    public static boolean isSecureRequest(RoutingContext ctx, boolean trustForwardedHeaders) {
        if (ctx.request().isSSL()) {
            return true;
        }
        if (!trustForwardedHeaders) {
            return false;
        }
        String forwardedProto = ctx.request().getHeader("X-Forwarded-Proto");
        return forwardedProto != null && "https".equalsIgnoreCase(forwardedProto.trim());
    }
}
