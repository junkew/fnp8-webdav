package nl.ecm.gateway.observability;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.opentelemetry.api.trace.Span;
import io.vertx.core.MultiMap;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.WebDavAuthFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

/**
 * Unified structured Wire-Tap &amp; Audit Logger for both WebDAV and WOPI traffic, exporting to
 * Grafana Loki via OpenTelemetry Logs while automatically redacting credentials and tokens.
 */
@ApplicationScoped
public class GatewayWireTapFilter {

    public static final String WIRE_LOGGER_NAME = "nl.ecm.gateway.WIRE";
    private static final Logger AUDIT_LOG = LoggerFactory.getLogger(WIRE_LOGGER_NAME);

    private static final Set<String> SENSITIVE_HEADERS = Set.of(
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie"
    );

    private static final List<String> INTERESTING_HEADERS = List.of(
            "User-Agent",
            "Depth",
            "Destination",
            "Overwrite",
            "If",
            "Lock-Token",
            "Timeout",
            "Translate",
            "Content-Type",
            "Content-Length",
            "Range",
            "If-Match",
            "If-None-Match",
            "X-MSDAVEXT",
            "X-WOPI-Override",
            "OC-Total-Length",
            "X-Upload-Total-Size",
            "OC-Checksum",
            "X-Checksum-SHA256",
            "X-OC-Mtime"
    );

    public static final String CTX_REQ_XML = "gateway.audit.reqXml";
    public static final String CTX_RES_XML = "gateway.audit.resXml";
    public static final String CTX_ERROR = "gateway.audit.error";

    @Inject
    GatewayConfig config;

    @Inject
    GatewayMetrics metrics;

    public void handleWebDav(RoutingContext ctx) {
        long startNanos = System.nanoTime();
        String client = ClientDetector.detect(ctx.request().getHeader("User-Agent"));
        tagSpan(ctx, "WEBDAV", client);
        ctx.addBodyEndHandler(v -> logWebDavExchange(ctx, startNanos, client));
        ctx.next();
    }

    public void handleWopi(RoutingContext ctx) {
        long startNanos = System.nanoTime();
        tagSpan(ctx, "WOPI", "WOPI-Collabora");
        ctx.addBodyEndHandler(v -> logWopiExchange(ctx, startNanos));
        ctx.next();
    }

    public void recordRequestXml(RoutingContext ctx, String xml) {
        if (!RuntimeMode.current().isProduction()
                && config.audit().enabled()
                && config.audit().logXmlBodies()
                && xml != null && !xml.isBlank()) {
            ctx.put(CTX_REQ_XML, truncate(xml, config.audit().maxXmlLogBytes()));
        }
    }

    public void recordResponseXml(RoutingContext ctx, String xml) {
        if (!RuntimeMode.current().isProduction()
                && config.audit().enabled()
                && config.audit().logXmlBodies()
                && xml != null && !xml.isBlank()) {
            ctx.put(CTX_RES_XML, truncate(xml, config.audit().maxXmlLogBytes()));
        }
    }

    public void logRestExchange(RoutingContext ctx, long durationMs) {
        if (!config.audit().enabled()) {
            return;
        }
        String method = ctx.request().method().name();
        String uri = redactSensitiveQueryParams(ctx.request().uri());
        int status = ctx.response().getStatusCode();
        long resBytes = ctx.response().bytesWritten();
        String user = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME);
        String remoteIp = resolveRemoteIp(ctx);
        emitLog("REST", "REST-API-v1", method, uri, status, durationMs, resBytes, remoteIp, user,
                Map.of(), ctx.get(CTX_ERROR), null, null);
    }

    public void recordError(RoutingContext ctx, String errorMessage) {
        if (config.audit().enabled() && errorMessage != null && !errorMessage.isBlank()) {
            ctx.put(CTX_ERROR, errorMessage);
        }
    }

    private void logWebDavExchange(RoutingContext ctx, long startNanos, String client) {
        long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
        String method = ctx.request().method().name();
        String uri = redactSensitiveQueryParams(ctx.request().uri());
        int status = ctx.response().getStatusCode();
        long resBytes = ctx.response().bytesWritten();
        String user = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME);
        String remoteIp = resolveRemoteIp(ctx);
        Map<String, String> reqHeaders = collectSanitizedHeaders(ctx.request().headers());

        metrics.recordRequest("WEBDAV", method, status, durationMs);
        if (config.audit().enabled()) {
            emitLog("WEBDAV", client, method, uri, status, durationMs, resBytes, remoteIp, user, reqHeaders,
                    ctx.get(CTX_ERROR), ctx.get(CTX_REQ_XML), ctx.get(CTX_RES_XML));
        }
    }

    private void logWopiExchange(RoutingContext ctx, long startNanos) {
        long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
        String method = ctx.request().method().name();
        String override = ctx.request().getHeader("X-WOPI-Override");
        String label = override != null ? method + "/" + sanitizeWopiOverride(override) : method;
        String path = ctx.request().path(); // omit query string so access_token is never logged
        int status = ctx.response().getStatusCode();
        long resBytes = ctx.response().bytesWritten();
        String user = ctx.get(WebDavAuthFilter.CTX_PRINCIPAL_NAME);
        String remoteIp = resolveRemoteIp(ctx);

        metrics.recordRequest("WOPI", label, status, durationMs);
        if (config.audit().enabled()) {
            emitLog("WOPI", "WOPI-Collabora", label, path, status, durationMs, resBytes, remoteIp, user,
                    Map.of(), ctx.get(CTX_ERROR), null, null);
        }
    }

    private static String sanitizeWopiOverride(String raw) {
        if (raw == null) {
            return "OTHER";
        }
        String upper = raw.trim().toUpperCase(Locale.ROOT);
        return switch (upper) {
            case "LOCK", "GET_LOCK", "REFRESH_LOCK", "UNLOCK", "PUT", "PUT_RELATIVE",
                    "RENAME_FILE", "DELETE", "READ_SECURE_STORE" -> upper;
            default -> "OTHER";
        };
    }

    private String resolveRemoteIp(RoutingContext ctx) {
        String ip = ctx.get(RateLimitAndAbuseFilter.CTX_REMOTE_IP);
        if (ip != null && !ip.isBlank()) {
            return ip;
        }
        return RateLimitAndAbuseFilter.resolveClientIp(ctx, config.security().trustForwardedHeaders());
    }

    private void emitLog(
            String protocol,
            String client,
            String method,
            String path,
            int status,
            long durationMs,
            long resBytes,
            String remoteIp,
            String user,
            Map<String, String> headers,
            String errMsg,
            String reqXml,
            String resXml
    ) {
        Span span = Span.current();
        if (span != null && span.getSpanContext().isValid()) {
            span.setAttribute("gateway.status", status);
            span.setAttribute("gateway.duration_ms", durationMs);
            span.setAttribute("gateway.res_bytes", resBytes);
            span.setAttribute("gateway.remote_ip", remoteIp);
        }

        MDC.put("gateway.client", client);
        MDC.put("gateway.method", method);
        MDC.put("gateway.path", path);
        MDC.put("gateway.status", String.valueOf(status));
        MDC.put("gateway.duration_ms", String.valueOf(durationMs));
        MDC.put("gateway.backend", config.backend());
        MDC.put("gateway.remote_ip", remoteIp);
        if (user != null) {
            MDC.put("gateway.user", user);
        }

        try {
            String safePath = singleLine(path == null ? "" : path);
            StringBuilder msg = new StringBuilder();
            msg.append(protocol).append(' ')
                    .append(method).append(' ').append(safePath)
                    .append(" -> ").append(status)
                    .append(" (").append(durationMs).append("ms, ").append(resBytes).append("B)")
                    .append(" ip=").append(singleLine(remoteIp))
                    .append(" client=").append(client);
            if (user != null) {
                msg.append(" user=").append(singleLine(user));
            }
            if (!headers.isEmpty()) {
                msg.append(" headers=").append(headers);
            }
            if (errMsg != null) {
                msg.append(" error=\"").append(singleLine(errMsg).replace('"', '\'')).append('"');
            }
            if (reqXml != null) {
                msg.append("\n  >> REQ-XML: ").append(redactXmlSecrets(singleLine(reqXml)));
            }
            if (resXml != null) {
                msg.append("\n  << RES-XML: ").append(redactXmlSecrets(singleLine(resXml)));
            }

            if (status >= 500) {
                AUDIT_LOG.error(msg.toString());
            } else if (status == 404 && isExpectedClientProbe(path)) {
                AUDIT_LOG.debug(msg.toString());
            } else if (status >= 400) {
                AUDIT_LOG.warn(msg.toString());
            } else {
                AUDIT_LOG.info(msg.toString());
            }
        } finally {
            MDC.remove("gateway.client");
            MDC.remove("gateway.method");
            MDC.remove("gateway.path");
            MDC.remove("gateway.status");
            MDC.remove("gateway.duration_ms");
            MDC.remove("gateway.backend");
            MDC.remove("gateway.remote_ip");
            MDC.remove("gateway.user");
        }
    }

    private static void tagSpan(RoutingContext ctx, String protocol, String client) {
        Span span = Span.current();
        if (span != null && span.getSpanContext().isValid()) {
            span.setAttribute("gateway.protocol", protocol);
            span.setAttribute("gateway.client", client);
            span.setAttribute("gateway.method", ctx.request().method().name());
            span.setAttribute("gateway.path", ctx.request().path());
        }
    }

    private static Map<String, String> collectSanitizedHeaders(MultiMap headers) {
        Map<String, String> map = new LinkedHashMap<>();
        for (String name : INTERESTING_HEADERS) {
            String val = headers.get(name);
            if (val != null) {
                if ("Lock-Token".equalsIgnoreCase(name) || "If".equalsIgnoreCase(name)) {
                    map.put(name, redactLockTokens(singleLine(val)));
                } else {
                    map.put(name, singleLine(val));
                }
            }
        }
        // Strict allowlist only: redact sensitive headers and never dump arbitrary X-* headers
        for (Map.Entry<String, String> e : headers.entries()) {
            String lower = e.getKey().toLowerCase(Locale.ROOT);
            if (SENSITIVE_HEADERS.contains(lower)) {
                map.put(e.getKey(), "<REDACTED>");
            }
        }
        return map;
    }

    private static String redactLockTokens(String headerValue) {
        return headerValue.replaceAll("(?i)<opaquelocktoken:[^>]+>", "<opaquelocktoken:REDACTED>");
    }

    private static String redactSensitiveQueryParams(String uri) {
        if (uri == null || uri.indexOf('?') < 0) {
            return uri;
        }
        return uri.replaceAll("(?i)(access_token|id_token|token|code|state|password)=[^&]+", "$1=<REDACTED>");
    }

    private static String redactXmlSecrets(String xml) {
        return xml.replaceAll("(?i)<([a-z0-9_]+:)?locktoken>.*?</([a-z0-9_]+:)?locktoken>", "<D:locktoken><REDACTED></D:locktoken>");
    }

    private static String truncate(String s, int maxChars) {
        if (s.length() <= maxChars) {
            return s;
        }
        return s.substring(0, maxChars) + "...[truncated " + (s.length() - maxChars) + " chars]";
    }

    private static boolean isExpectedClientProbe(String path) {
        if (path == null) {
            return false;
        }
        String lower = path.toLowerCase(Locale.ROOT);
        int q = lower.indexOf('?');
        if (q >= 0) {
            lower = lower.substring(0, q);
        }
        String trimmed = lower.endsWith("/") && lower.length() > 1
                ? lower.substring(0, lower.length() - 1)
                : lower;
        int slash = trimmed.lastIndexOf('/');
        String name = slash >= 0 ? trimmed.substring(slash + 1) : trimmed;
        return "desktop.ini".equals(name)
                || "thumbs.db".equals(name)
                || "folder.jpg".equals(name)
                || "folder.gif".equals(name)
                || "favicon.ico".equals(name)
                || "autorun.inf".equals(name)
                || ".ds_store".equals(name)
                || ".duckversions".equals(name)
                || "vault.uvf".equals(name)
                || name.startsWith("._");
    }

    private static String singleLine(String xml) {
        return xml.replace("\r", "").replace("\n", " ").replaceAll("\\s{2,}", " ").trim();
    }
}
