package nl.ecm.gateway.security;

import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;

/**
 * Per-IP rate-limiting and abuse-detection Vert.x filter mounted before WebDAV/WOPI handlers.
 *
 * <p>Protects both the gateway and downstream ECM backends (IBM FileNet P8 / OpenText) against
 * request floods, runaway client loops, and brute-force credential stuffing by returning
 * {@code 429 Too Many Requests} with {@code Retry-After} and raising structured
 * {@link SecurityAlertEmitter} events toward Grafana Loki.
 */
@ApplicationScoped
public class RateLimitAndAbuseFilter {

    public static final String CTX_REMOTE_IP = "gateway.security.remoteIp";
    private static final int MAX_TRACKED_KEYS = 8192;

    private static final class MinuteCounter {
        final long windowStartEpochSec;
        final AtomicInteger count = new AtomicInteger(0);
        volatile boolean alerted;

        MinuteCounter(long windowStartEpochSec) {
            this.windowStartEpochSec = windowStartEpochSec;
        }
    }

    @Inject
    GatewayConfig config;

    @Inject
    SecurityAlertEmitter alertEmitter;

    private final ConcurrentHashMap<String, MinuteCounter> counters = new ConcurrentHashMap<>();
    private volatile Integer readLimitOverride;
    private volatile Integer generalLimitOverride;
    private volatile Integer authLimitOverride;

    public void setLimitOverridesForTest(Integer generalPerMin, Integer authPerMin) {
        this.readLimitOverride = generalPerMin;
        this.generalLimitOverride = generalPerMin;
        this.authLimitOverride = authPerMin;
    }

    public void setLimitOverridesForTest(Integer readPerMin, Integer writePerMin, Integer authPerMin) {
        this.readLimitOverride = readPerMin;
        this.generalLimitOverride = writePerMin;
        this.authLimitOverride = authPerMin;
    }

    public void resetForTest() {
        counters.clear();
        readLimitOverride = null;
        generalLimitOverride = null;
        authLimitOverride = null;
    }

    void register(@Observes Router router) {
        router.route("/*").order(-1050).handler(this::handle);
    }

    public void handle(RoutingContext ctx) {
        String path = ctx.request().path();
        if (path != null && ("/q".equals(path) || path.startsWith("/q/"))) {
            ctx.next();
            return;
        }

        String remoteIp = resolveClientIp(ctx, config.security().trustForwardedHeaders());
        ctx.put(CTX_REMOTE_IP, remoteIp);

        // Observe 401/403 outcomes before headers flush for brute-force / authorization-failure spike alerting.
        // Skip unauthenticated RFC 9110 auth challenges (401 with WWW-Authenticate and no Authorization header),
        // which WebDAV clients such as Windows MiniRedir legitimately emit on every HEAD probe during bulk uploads.
        ctx.addHeadersEndHandler(v -> {
            int status = ctx.response().getStatusCode();
            if (status == 401 || status == 403) {
                String user = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME);
                String authHeader = ctx.request().getHeader("Authorization");
                boolean unauthenticatedChallenge = status == 401
                        && (authHeader == null || authHeader.isBlank())
                        && user == null
                        && ctx.response().headers().contains("WWW-Authenticate");
                if (!unauthenticatedChallenge) {
                    alertEmitter.recordAuthOrAccessFailure(
                            remoteIp,
                            user,
                            ctx.request().method().name(),
                            path,
                            status
                    );
                }
            }
        });

        if (!config.security().rateLimitEnabled()) {
            ctx.next();
            return;
        }

        boolean authSensitive = isAuthOrManagementPath(path);
        boolean readMethod = !authSensitive && isReadMethod(ctx.request().method().name());

        int limit;
        String tierLabel;
        String bucketPrefix;
        if (authSensitive) {
            limit = authLimitOverride != null ? authLimitOverride : config.security().rateLimitAuthRequestsPerMinute();
            tierLabel = "auth/management";
            bucketPrefix = "auth:";
        } else if (readMethod) {
            limit = readLimitOverride != null ? readLimitOverride : config.security().rateLimitReadRequestsPerMinute();
            tierLabel = "read";
            bucketPrefix = "read:";
        } else {
            limit = generalLimitOverride != null ? generalLimitOverride : config.security().rateLimitRequestsPerMinute();
            tierLabel = "write";
            bucketPrefix = "write:";
        }

        if (limit <= 0) {
            ctx.next();
            return;
        }

        long nowSec = Instant.now().getEpochSecond();
        if (counters.size() > MAX_TRACKED_KEYS) {
            counters.entrySet().removeIf(e -> nowSec - e.getValue().windowStartEpochSec >= 60);
        }

        String bucketKey = bucketPrefix + remoteIp;
        MinuteCounter counter = counters.compute(bucketKey, (k, existing) -> {
            if (existing == null || nowSec - existing.windowStartEpochSec >= 60) {
                return new MinuteCounter(nowSec);
            }
            return existing;
        });

        int current = counter.count.incrementAndGet();
        long retryAfter = Math.max(1L, 60L - (nowSec - counter.windowStartEpochSec));
        ctx.response()
                .putHeader("X-RateLimit-Tier", tierLabel)
                .putHeader("X-RateLimit-Limit", String.valueOf(limit))
                .putHeader("X-RateLimit-Remaining", String.valueOf(Math.max(0, limit - current)));

        if (current > limit) {
            if (!counter.alerted) {
                counter.alerted = true;
                alertEmitter.emit(
                        SecurityAlertEmitter.AlertType.RATE_LIMIT_EXCEEDED,
                        SecurityAlertEmitter.Severity.MEDIUM,
                        remoteIp,
                        ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                        ctx.request().method().name(),
                        path,
                        "Exceeded " + tierLabel
                                + " rate limit (" + current + "/" + limit + " req/min)"
                );
            }
            ctx.response()
                    .setStatusCode(429)
                    .putHeader("Retry-After", String.valueOf(retryAfter))
                    .putHeader("Content-Type", "text/plain; charset=utf-8")
                    .end("Too Many Requests: " + tierLabel + " rate limit exceeded (" + limit + "/min). Retry after " + retryAfter + "s.");
            return;
        }

        ctx.next();
    }

    private static boolean isReadMethod(String method) {
        return "PROPFIND".equalsIgnoreCase(method)
                || "GET".equalsIgnoreCase(method)
                || "HEAD".equalsIgnoreCase(method)
                || "OPTIONS".equalsIgnoreCase(method)
                || "REPORT".equalsIgnoreCase(method);
    }

    public static String resolveClientIp(RoutingContext ctx, boolean trustForwardedHeaders) {
        if (trustForwardedHeaders) {
            String xff = ctx.request().getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                int comma = xff.indexOf(',');
                String first = (comma > 0 ? xff.substring(0, comma) : xff).trim();
                if (!first.isEmpty()) {
                    return first;
                }
            }
        }
        return ctx.request().remoteAddress() != null && ctx.request().remoteAddress().hostAddress() != null
                ? ctx.request().remoteAddress().hostAddress()
                : "unknown";
    }

    private static boolean isAuthOrManagementPath(String path) {
        if (path == null) {
            return false;
        }
        return path.startsWith("/wopi/oidc/")
                || path.equals("/wopi/token")
                || path.startsWith("/wopi/folder/");
    }
}
