package nl.ecm.gateway.security;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;

/**
 * Identity- and AD/ISVD-group-aware binary content download rate limiter (DLP shield).
 *
 * <p>Unlike metadata reads ({@code PROPFIND}, {@code desktop.ini}, search), actual binary document
 * downloads ({@code GET} on real documents across WebDAV, REST {@code /api/v1/nodes/content}, and
 * WOPI {@code GetFile}) are tracked per authenticated user and capped according to the caller's
 * matched ISVD/AD/Keycloak role profiles ({@link RoleDefinition#contentDownloadRateLimitPerMin()}).
 */
@ApplicationScoped
public class ContentDownloadRateLimiter {

    private static final int MAX_TRACKED_USERS = 25_000;

    public record QuotaResolution(
            int limitPerMinute,
            boolean matchedByRole,
            List<String> matchedRoleIds,
            String profileLabel
    ) {
    }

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
    AppStateStoreRegistry stateRegistry;

    @Inject
    SecurityAlertEmitter alertEmitter;

    private final ConcurrentHashMap<String, MinuteCounter> counters = new ConcurrentHashMap<>();
    private volatile Integer defaultLimitOverride;

    public void setDefaultLimitOverrideForTest(Integer limitPerMin) {
        this.defaultLimitOverride = limitPerMin;
    }

    public void resetForTest() {
        counters.clear();
        defaultLimitOverride = null;
    }

    public QuotaResolution resolveQuota(GatewayPrincipal principal) {
        int fallbackDefault = defaultLimitOverride != null
                ? defaultLimitOverride
                : config.security().rateLimitContentDownloadRequestsPerMinute();

        if (principal == null || (principal.groups().isEmpty() && principal.roles().isEmpty())) {
            return new QuotaResolution(fallbackDefault, false, List.of(), "default");
        }

        List<String> matchedIds = new ArrayList<>();
        int highestRoleLimit = -1;
        for (RoleDefinition role : stateRegistry.active().listRoles()) {
            if (!role.boundGroups().isEmpty() && principal.hasAnyRoleOrGroup(role.boundGroups())) {
                matchedIds.add(role.roleId());
                if (role.contentDownloadRateLimitPerMin() > highestRoleLimit) {
                    highestRoleLimit = role.contentDownloadRateLimitPerMin();
                }
            }
        }

        if (matchedIds.isEmpty()) {
            return new QuotaResolution(fallbackDefault, false, List.of(), "default");
        }
        return new QuotaResolution(
                highestRoleLimit,
                true,
                List.copyOf(matchedIds),
                String.join(",", matchedIds)
        );
    }

    public void enforce(RoutingContext ctx, GatewayPrincipal principal, DavPath path) {
        if (!config.security().rateLimitEnabled()) {
            return;
        }

        QuotaResolution quota = resolveQuota(principal);
        int limit = quota.limitPerMinute();
        String remoteIp = ctx != null ? ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP) : "unknown";
        String userId = principal != null ? principal.userId() : "anonymous";
        String pathStr = path != null ? path.value() : "/";

        // Role explicitly grants 0 binary downloads/min (e.g. Administrator, Technical Admin, Functional Admin, Zien)
        if (quota.matchedByRole() && limit == 0) {
            if (ctx != null) {
                ctx.response()
                        .putHeader("X-RateLimit-Tier", "content-download")
                        .putHeader("X-RateLimit-Profile", quota.profileLabel())
                        .putHeader("X-RateLimit-Limit", "0")
                        .putHeader("X-RateLimit-Remaining", "0");
            }
            alertEmitter.emit(
                    SecurityAlertEmitter.AlertType.CONTENT_DOWNLOAD_SPIKE,
                    SecurityAlertEmitter.Severity.HIGH,
                    remoteIp,
                    userId,
                    "GET",
                    pathStr,
                    "Blocked binary content download for zero-content role profile [" + quota.profileLabel() + "]"
            );
            throw DavException.forbidden(
                    "Binaire document-downloads zijn niet toegestaan voor rolprofiel '" + quota.profileLabel()
                            + "' (Separation of Duties / DLP)."
            );
        }

        if (limit < 0) {
            return;
        }

        String bucketKey = isNamedUser(principal) ? ("user:" + userId) : ("ip:" + remoteIp);
        long nowSec = Instant.now().getEpochSecond();
        if (counters.size() > MAX_TRACKED_USERS) {
            counters.entrySet().removeIf(e -> nowSec - e.getValue().windowStartEpochSec >= 60);
        }

        MinuteCounter counter = counters.compute(bucketKey, (k, existing) -> {
            if (existing == null || nowSec - existing.windowStartEpochSec >= 60) {
                return new MinuteCounter(nowSec);
            }
            return existing;
        });

        int current = counter.count.incrementAndGet();
        long retryAfter = Math.max(1L, 60L - (nowSec - counter.windowStartEpochSec));

        if (ctx != null) {
            ctx.response()
                    .putHeader("X-RateLimit-Tier", "content-download")
                    .putHeader("X-RateLimit-Profile", quota.profileLabel())
                    .putHeader("X-RateLimit-Limit", String.valueOf(limit))
                    .putHeader("X-RateLimit-Remaining", String.valueOf(Math.max(0, limit - current)));
        }

        if (current > limit) {
            if (!counter.alerted) {
                counter.alerted = true;
                alertEmitter.emit(
                        SecurityAlertEmitter.AlertType.CONTENT_DOWNLOAD_SPIKE,
                        SecurityAlertEmitter.Severity.HIGH,
                        remoteIp,
                        userId,
                        "GET",
                        pathStr,
                        "Binary content download DLP limit exceeded for profile [" + quota.profileLabel()
                                + "] (" + current + "/" + limit + " downloads/min)"
                );
            }
            if (ctx != null) {
                ctx.response().putHeader("Retry-After", String.valueOf(retryAfter));
            }
            throw new DavException(
                    429,
                    "Too Many Requests: binaire download-limiet voor profiel '" + quota.profileLabel()
                            + "' bereikt (" + limit + "/min). Probeer opnieuw over " + retryAfter + "s."
            );
        }
    }

    private static boolean isNamedUser(GatewayPrincipal principal) {
        return principal != null
                && principal.authType() != GatewayPrincipal.AuthType.SERVICE_ACCOUNT
                && !"anonymous".equalsIgnoreCase(principal.userId());
    }
}
