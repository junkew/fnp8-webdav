package nl.ecm.gateway.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;

/**
 * Per-IP rate-limiting and abuse-detection Vert.x filter mounted before WebDAV/WOPI/REST handlers.
 *
 * <p>Uses a hard-bounded Caffeine cache (preventing heap exhaustion under spoofed-IP floods) and
 * selects the rightmost proxy-appended IP from {@code X-Forwarded-For} when
 * {@code gateway.security.trust-forwarded-headers=true}.
 */
@ApplicationScoped
public class RateLimitAndAbuseFilter {

    public static final String CTX_REMOTE_IP = "gateway.security.remoteIp";
    private static final int MAX_TRACKED_KEYS = 8192;
    private static final Pattern SAFE_IP_CHARS = Pattern.compile("^[0-9a-fA-F.:\\[\\]]{2,64}$");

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

    private final Cache<String, MinuteCounter> counters = Caffeine.newBuilder()
            .maximumSize(MAX_TRACKED_KEYS)
            .expireAfterWrite(Duration.ofMinutes(2))
            .build();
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
        counters.invalidateAll();
        readLimitOverride = null;
        generalLimitOverride = null;
        authLimitOverride = null;
    }

    void register(@Observes Router router) {
        router.route("/*").order(-1050).handler(this::handle);
    }

    public void handle(RoutingContext ctx) {
        String path = ctx.request().path();
        if (path != null && ("/q/health".equals(path) || path.startsWith("/q/health/"))) {
            ctx.next();
            return;
        }

        String remoteIp = resolveClientIp(ctx, config.security().trustForwardedHeaders());
        ctx.put(CTX_REMOTE_IP, remoteIp);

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
        boolean chunkUpload = !authSensitive && !readMethod && isChunkUploadPut(ctx.request().method().name(), path);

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
        } else if (chunkUpload) {
            limit = generalLimitOverride != null
                    ? generalLimitOverride
                    : config.security().rateLimitChunkRequestsPerMinute();
            tierLabel = "chunk-upload";
            bucketPrefix = "chunk:";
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
        String bucketKey = bucketPrefix + remoteIp;
        MinuteCounter counter = counters.asMap().compute(bucketKey, (k, existing) -> {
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

    private boolean isChunkUploadPut(String method, String path) {
        if (!"PUT".equalsIgnoreCase(method) || path == null) {
            return false;
        }
        if (config == null || config.webdav() == null || config.webdav().chunkedUploads() == null
                || !config.webdav().chunkedUploads().enabled()) {
            return false;
        }
        String rawPrefix = config.webdav().chunkedUploads().stagingPrefix();
        if (rawPrefix == null || rawPrefix.isBlank()) {
            return false;
        }
        String normalized = rawPrefix.trim();
        if (!normalized.startsWith("/")) {
            normalized = "/" + normalized;
        }
        while (normalized.endsWith("/") && normalized.length() > 1) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return path.startsWith(normalized + "/");
    }

    private static boolean isReadMethod(String method) {
        return "PROPFIND".equalsIgnoreCase(method)
                || "GET".equalsIgnoreCase(method)
                || "HEAD".equalsIgnoreCase(method)
                || "OPTIONS".equalsIgnoreCase(method)
                || "REPORT".equalsIgnoreCase(method);
    }

    /**
     * Resolves the client IP. When {@code trustForwardedHeaders=true} (behind an OpenShift HAProxy
     * Route or trusted reverse proxy), selects the <strong>rightmost</strong> IP appended by the
     * proxy rather than the client-spoofable leftmost value, and validates IP syntax.
     */
    public static String resolveClientIp(RoutingContext ctx, boolean trustForwardedHeaders) {
        if (trustForwardedHeaders) {
            String xff = ctx.request().getHeader("X-Forwarded-For");
            if (xff != null && !xff.isBlank()) {
                int lastComma = xff.lastIndexOf(',');
                String rightmost = (lastComma >= 0 ? xff.substring(lastComma + 1) : xff).trim();
                if (SAFE_IP_CHARS.matcher(rightmost).matches()) {
                    return rightmost;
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
        String p = path.toLowerCase(Locale.ROOT);
        return p.startsWith("/wopi/oidc/")
                || p.startsWith("/wopi/token")
                || p.startsWith("/wopi/folder/")
                || p.startsWith("/api/v1/auth/")
                || p.startsWith("/api/v1/acl")
                || p.startsWith("/api/v1/roles")
                || p.startsWith("/api/v1/scopes")
                || p.startsWith("/api/v1/directory/")
                || p.startsWith("/api/v1/search/filenet/");
    }
}
