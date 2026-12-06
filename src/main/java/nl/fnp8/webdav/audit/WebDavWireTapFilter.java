package nl.fnp8.webdav.audit;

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
import nl.fnp8.webdav.config.WebDavConfig;
import org.jboss.logging.Logger;
import org.jboss.logging.MDC;

/**
 * Structured WebDAV Wire-Tap & Audit Logger designed for Grafana Loki (via OpenTelemetry Logs / LGTM).
 *
 * <p>Captures client type, WebDAV headers ({@code Depth}, {@code Destination}, {@code If}, {@code Lock-Token},
 * {@code Overwrite}, {@code Translate}), timing, status codes, and XML request/response bodies while
 * automatically redacting credentials and skipping binary upload/download payloads.
 */
@ApplicationScoped
public class WebDavWireTapFilter {

    private static final Logger AUDIT_LOG = Logger.getLogger("nl.fnp8.webdav.WIRE");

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
            "X-MSDAVEXT"
    );

    public static final String CTX_START_NANOS = "webdav.audit.startNanos";
    public static final String CTX_REQ_XML = "webdav.audit.reqXml";
    public static final String CTX_RES_XML = "webdav.audit.resXml";
    public static final String CTX_ERROR = "webdav.audit.error";
    public static final String CTX_CLIENT = "webdav.audit.client";

    @Inject
    WebDavConfig config;

    public void handle(RoutingContext ctx) {
        if (!config.audit().enabled()) {
            ctx.next();
            return;
        }

        long startNanos = System.nanoTime();
        String userAgent = ctx.request().getHeader("User-Agent");
        String client = ClientDetector.detect(userAgent);

        ctx.put(CTX_START_NANOS, startNanos);
        ctx.put(CTX_CLIENT, client);

        Span span = Span.current();
        if (span != null && span.getSpanContext().isValid()) {
            span.setAttribute("webdav.client", client);
            span.setAttribute("webdav.method", ctx.request().method().name());
            span.setAttribute("webdav.path", ctx.request().uri());
            putSpanHeader(span, "webdav.depth", ctx.request().getHeader("Depth"));
            putSpanHeader(span, "webdav.destination", ctx.request().getHeader("Destination"));
            putSpanHeader(span, "webdav.lock_token", ctx.request().getHeader("Lock-Token"));
        }

        ctx.addBodyEndHandler(v -> logCompletedExchange(ctx, startNanos, client));
        ctx.next();
    }

    public void recordRequestXml(RoutingContext ctx, String xml) {
        if (config.audit().enabled() && config.audit().logXmlBodies() && xml != null && !xml.isBlank()) {
            ctx.put(CTX_REQ_XML, truncate(xml, config.audit().maxXmlLogBytes()));
        }
    }

    public void recordResponseXml(RoutingContext ctx, String xml) {
        if (config.audit().enabled() && config.audit().logXmlBodies() && xml != null && !xml.isBlank()) {
            ctx.put(CTX_RES_XML, truncate(xml, config.audit().maxXmlLogBytes()));
        }
    }

    public void recordError(RoutingContext ctx, String errorMessage) {
        if (config.audit().enabled() && errorMessage != null && !errorMessage.isBlank()) {
            ctx.put(CTX_ERROR, errorMessage);
        }
    }

    private void logCompletedExchange(RoutingContext ctx, long startNanos, String client) {
        long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
        String method = ctx.request().method().name();
        String uri = ctx.request().uri();
        int status = ctx.response().getStatusCode();
        long resBytes = ctx.response().bytesWritten();
        String depth = safeHeader(ctx, "Depth");
        String destination = safeHeader(ctx, "Destination");
        String user = ctx.get("webdav.principal.name");

        Span span = Span.current();
        if (span != null && span.getSpanContext().isValid()) {
            span.setAttribute("webdav.status", status);
            span.setAttribute("webdav.duration_ms", durationMs);
            span.setAttribute("webdav.res_bytes", resBytes);
        }

        Map<String, String> reqHeaders = collectSanitizedHeaders(ctx.request().headers());
        String reqXml = ctx.get(CTX_REQ_XML);
        String resXml = ctx.get(CTX_RES_XML);
        String errMsg = ctx.get(CTX_ERROR);

        MDC.put("webdav.client", client);
        MDC.put("webdav.method", method);
        MDC.put("webdav.path", uri);
        MDC.put("webdav.status", String.valueOf(status));
        MDC.put("webdav.duration_ms", String.valueOf(durationMs));
        MDC.put("webdav.backend", config.backend());
        if (!depth.isEmpty()) {
            MDC.put("webdav.depth", depth);
        }
        if (!destination.isEmpty()) {
            MDC.put("webdav.destination", destination);
        }
        if (user != null) {
            MDC.put("webdav.user", user);
        }

        try {
            StringBuilder msg = new StringBuilder();
            msg.append("WEBDAV ")
                    .append(method).append(' ').append(uri)
                    .append(" -> ").append(status)
                    .append(" (").append(durationMs).append("ms, ").append(resBytes).append("B)")
                    .append(" client=").append(client);
            if (user != null) {
                msg.append(" user=").append(user);
            }
            if (!reqHeaders.isEmpty()) {
                msg.append(" headers=").append(reqHeaders);
            }
            if (errMsg != null) {
                msg.append(" error=\"").append(errMsg).append('"');
            }
            if (reqXml != null) {
                msg.append("\n  >> REQ-XML: ").append(singleLine(reqXml));
            }
            if (resXml != null) {
                msg.append("\n  << RES-XML: ").append(singleLine(resXml));
            }

            if (status >= 500) {
                AUDIT_LOG.error(msg.toString());
            } else if (status >= 400) {
                AUDIT_LOG.warn(msg.toString());
            } else {
                AUDIT_LOG.info(msg.toString());
            }
        } finally {
            MDC.remove("webdav.client");
            MDC.remove("webdav.method");
            MDC.remove("webdav.path");
            MDC.remove("webdav.status");
            MDC.remove("webdav.duration_ms");
            MDC.remove("webdav.backend");
            MDC.remove("webdav.depth");
            MDC.remove("webdav.destination");
            MDC.remove("webdav.user");
        }
    }

    private static Map<String, String> collectSanitizedHeaders(MultiMap headers) {
        Map<String, String> map = new LinkedHashMap<>();
        for (String name : INTERESTING_HEADERS) {
            String val = headers.get(name);
            if (val != null) {
                map.put(name, val);
            }
        }
        for (Map.Entry<String, String> e : headers.entries()) {
            String lower = e.getKey().toLowerCase(Locale.ROOT);
            if (SENSITIVE_HEADERS.contains(lower)) {
                map.put(e.getKey(), "<REDACTED>");
            } else if (lower.startsWith("x-") && !map.containsKey(e.getKey())) {
                map.put(e.getKey(), e.getValue());
            }
        }
        return map;
    }

    private static void putSpanHeader(Span span, String attr, String value) {
        if (value != null && !value.isBlank()) {
            span.setAttribute(attr, value);
        }
    }

    private static String safeHeader(RoutingContext ctx, String name) {
        String val = ctx.request().getHeader(name);
        return val == null ? "" : val;
    }

    private static String truncate(String s, int maxChars) {
        if (s.length() <= maxChars) {
            return s;
        }
        return s.substring(0, maxChars) + "...[truncated " + (s.length() - maxChars) + " chars]";
    }

    private static String singleLine(String xml) {
        return xml.replace("\r", "").replace("\n", " ").replaceAll("\\s{2,}", " ").trim();
    }
}
