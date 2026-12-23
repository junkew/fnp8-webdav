package nl.ecm.gateway.security;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

/**
 * Dedicated structured security alerting &amp; anomaly signaling emitter exporting to Grafana Loki
 * and OpenTelemetry spans under logger category {@code nl.ecm.gateway.SECURITY}.
 *
 * <p>Emits high-signal alerts for rate-limit bursts, {@code 401}/{@code 403} brute-force spikes,
 * URL fragment abuse, open-redirect blocks, cross-origin WebDAV {@code Destination} attacks,
 * CSRF origin mismatches, oversized XML payloads, and path traversal attempts.
 */
@ApplicationScoped
public class SecurityAlertEmitter {

    public static final String SECURITY_LOGGER_NAME = "nl.ecm.gateway.SECURITY";
    private static final Logger SEC_LOG = LoggerFactory.getLogger(SECURITY_LOGGER_NAME);

    public enum Severity {
        MEDIUM, HIGH, CRITICAL
    }

    public enum AlertType {
        RATE_LIMIT_EXCEEDED,
        CONTENT_DOWNLOAD_SPIKE,
        AUTH_FAILURE_SPIKE,
        URL_FRAGMENT_REJECTED,
        OPEN_REDIRECT_BLOCKED,
        CROSS_ORIGIN_DESTINATION_BLOCKED,
        CSRF_ORIGIN_MISMATCH,
        XML_BODY_TOO_LARGE,
        PATH_TRAVERSAL_ATTEMPT,
        INVALID_JWT_ATTEMPT,
        PROPFIND_LIMIT_EXCEEDED
    }

    public record SecurityAlert(
            Instant timestamp,
            AlertType type,
            Severity severity,
            String remoteIp,
            String user,
            String method,
            String path,
            String detail
    ) {
    }

    private static final class FailureWindow {
        long windowStartEpochSec;
        final AtomicInteger count = new AtomicInteger(0);
        volatile boolean alertedInWindow;

        FailureWindow(long startSec) {
            this.windowStartEpochSec = startSec;
        }
    }

    private static final int MAX_RECENT_ALERTS = 100;
    private static final int MAX_TRACKED_IPS = 4096;

    @Inject
    GatewayConfig config;

    private final Deque<SecurityAlert> recentAlerts = new ArrayDeque<>();
    private final Cache<String, FailureWindow> authFailureWindows = Caffeine.newBuilder()
            .maximumSize(MAX_TRACKED_IPS)
            .expireAfterWrite(Duration.ofMinutes(2))
            .build();
    private volatile Integer authFailureThresholdOverride;

    public void setAuthFailureThresholdOverride(Integer threshold) {
        this.authFailureThresholdOverride = threshold;
    }

    public void emit(
            AlertType type,
            Severity severity,
            String remoteIp,
            String user,
            String method,
            String path,
            String detail
    ) {
        String ip = safe(remoteIp, "unknown");
        String principal = safe(user, "anonymous");
        String httpMethod = safe(method, "-");
        String reqPath = safe(path, "-");
        String msg = safe(detail, type.name());

        SecurityAlert alert = new SecurityAlert(Instant.now(), type, severity, ip, principal, httpMethod, reqPath, msg);
        synchronized (recentAlerts) {
            if (recentAlerts.size() >= MAX_RECENT_ALERTS) {
                recentAlerts.removeFirst();
            }
            recentAlerts.addLast(alert);
        }

        Span span = Span.current();
        if (span != null && span.getSpanContext().isValid()) {
            span.addEvent("SECURITY_ALERT", Attributes.of(
                    AttributeKey.stringKey("gateway.alert"), type.name(),
                    AttributeKey.stringKey("gateway.severity"), severity.name(),
                    AttributeKey.stringKey("gateway.remote_ip"), ip,
                    AttributeKey.stringKey("gateway.detail"), msg
            ));
        }

        MDC.put("gateway.alert", type.name());
        MDC.put("gateway.severity", severity.name());
        MDC.put("gateway.remote_ip", ip);
        MDC.put("gateway.user", principal);
        MDC.put("gateway.method", httpMethod);
        MDC.put("gateway.path", reqPath);
        try {
            String formatted = "SECURITY_ALERT type=" + type.name()
                    + " severity=" + severity.name()
                    + " ip=" + ip
                    + " user=" + principal
                    + " method=" + httpMethod
                    + " path=" + reqPath
                    + " detail=\"" + msg.replace('"', '\'') + "\"";
            if (severity == Severity.CRITICAL || severity == Severity.HIGH) {
                SEC_LOG.error(formatted);
            } else {
                SEC_LOG.warn(formatted);
            }
        } finally {
            MDC.remove("gateway.alert");
            MDC.remove("gateway.severity");
            MDC.remove("gateway.remote_ip");
            MDC.remove("gateway.user");
            MDC.remove("gateway.method");
            MDC.remove("gateway.path");
        }
    }

    /**
     * Tracks {@code 401}/{@code 403} failures per client IP over a 60-second window and fires
     * {@link AlertType#AUTH_FAILURE_SPIKE} once the configured threshold is reached.
     */
    public void recordAuthOrAccessFailure(String remoteIp, String user, String method, String path, int status) {
        if (status != 401 && status != 403) {
            return;
        }
        int threshold = authFailureThresholdOverride != null
                ? authFailureThresholdOverride
                : config.security().authFailureAlertThreshold();
        if (threshold <= 0) {
            return;
        }
        String ip = safe(remoteIp, "unknown");
        long nowSec = Instant.now().getEpochSecond();

        FailureWindow win = authFailureWindows.asMap().compute(ip, (k, existing) -> {
            if (existing == null || nowSec - existing.windowStartEpochSec >= 60) {
                return new FailureWindow(nowSec);
            }
            return existing;
        });

        int count = win.count.incrementAndGet();
        if (count >= threshold && !win.alertedInWindow) {
            win.alertedInWindow = true;
            emit(
                    AlertType.AUTH_FAILURE_SPIKE,
                    Severity.HIGH,
                    ip,
                    user,
                    method,
                    path,
                    count + " authentication/authorization failures (" + status + ") from IP " + ip + " within 60s"
            );
        }
    }

    public List<SecurityAlert> recentAlerts() {
        synchronized (recentAlerts) {
            return new ArrayList<>(recentAlerts);
        }
    }

    public void resetForTest() {
        synchronized (recentAlerts) {
            recentAlerts.clear();
        }
        authFailureWindows.invalidateAll();
        authFailureThresholdOverride = null;
    }

    private static String safe(String val, String fallback) {
        return (val == null || val.isBlank()) ? fallback : val.replaceAll("[\\r\\n]+", " ").trim();
    }
}
