package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.observability.GatewayMetrics;
import nl.ecm.gateway.protocol.http.HttpStreamUtil;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;

/**
 * RFC 9110 / RFC 4918 {@code GET} with chunked streaming and HTTP {@code Range} ({@code 206 Partial Content}) support.
 */
@ApplicationScoped
public class GetHandler implements WebDavMethodHandler {

    @Inject
    ContentDownloadRateLimiter contentDownloadRateLimiter;

    @Inject
    GatewayMetrics metrics;

    @Override
    public HttpMethod method() {
        return HttpMethod.GET;
    }

    @Override
    public boolean isWriteOperation() {
        return false;
    }

    @Override
    public void handle(DavContext ctx) throws Exception {
        DavNode node = ctx.repository().find(ctx.principal(), ctx.path())
                .orElseThrow(() -> DavException.notFound("Resource not found: " + ctx.path()));

        if (node.isCollection()) {
            // Friendly HTML directory listing for browser / quick local inspection
            List<DavNode> children = ctx.repository().listChildren(ctx.principal(), node.path());
            String html = renderHtmlDirectory(node, children);
            byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
            ctx.response()
                    .setStatusCode(200)
                    .putHeader("Content-Type", "text/html; charset=utf-8")
                    .putHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
                    .putHeader("Content-Length", String.valueOf(bytes.length))
                    .end(Buffer.buffer(bytes));
            return;
        }

        boolean virtualInfo = isVirtualSystemFile(node);
        if (!virtualInfo) {
            if (!node.path().isRoot()) {
                nl.ecm.gateway.core.domain.FolderWritePolicy parentPolicy = ctx.repository()
                        .find(ctx.principal(), node.path().parent())
                        .map(nl.ecm.gateway.core.domain.FolderWritePolicy::fromNode)
                        .orElse(nl.ecm.gateway.core.domain.FolderWritePolicy.UNRESTRICTED);
                if (parentPolicy.blockDownload()) {
                    throw DavException.forbidden(parentPolicy.reason().isEmpty()
                            ? "Downloaden/exporteren is geblokkeerd door DLP-beleid op map '" + node.path().parent().value() + "'."
                            : parentPolicy.reason());
                }
            }
        }

        if (matchesIfNoneMatch(ctx.header("If-None-Match"), node.etag())) {
            ctx.response()
                    .setStatusCode(304)
                    .putHeader("ETag", node.etag())
                    .putHeader("Last-Modified", DavContext.formatHttpDate(node.lastModifiedAt()))
                    .end();
            return;
        }

        if (!virtualInfo) {
            contentDownloadRateLimiter.enforce(ctx.routingContext(), ctx.principal(), node.path());
        }

        try (DavContentStream content = ctx.repository().openContent(ctx.principal(), node.path())) {
            long total = content.contentLength();
            String rangeHeader = ctx.header("Range");
            String ifRangeHeader = ctx.header("If-Range");

            if (rangeHeader != null && rangeHeader.startsWith("bytes=") && total > 0
                    && matchesIfRange(ifRangeHeader, content.etag(), content.lastModifiedAt())) {
                streamByteRange(ctx, node, content, rangeHeader, total);
                return;
            }

            var res = ctx.response()
                    .setStatusCode(200)
                    .putHeader("Content-Type", content.contentType())
                    .putHeader("ETag", content.etag())
                    .putHeader("Last-Modified", DavContext.formatHttpDate(content.lastModifiedAt()))
                    .putHeader("Accept-Ranges", "bytes");
            if (virtualInfo) {
                res.putHeader("Cache-Control", "private, max-age=60");
            }
            HttpStreamUtil.applyActiveContentSandboxHeaders(res, content.contentType(), node.displayName());

            if (total >= 0) {
                res.putHeader("Content-Length", String.valueOf(total));
            } else {
                res.setChunked(true);
            }

            long written = HttpStreamUtil.streamWithBackpressure(content.stream(), res, Long.MAX_VALUE);
            metrics.recordDownloadBytes("WEBDAV", written);
            res.end();
        }
    }

    private void streamByteRange(DavContext ctx, DavNode node, DavContentStream content, String rangeHeader, long total) throws Exception {
        String spec = rangeHeader.substring("bytes=".length()).trim();
        int comma = spec.indexOf(',');
        if (comma > 0) {
            spec = spec.substring(0, comma).trim();
        }
        int dash = spec.indexOf('-');
        if (dash < 0) {
            throw DavException.badRequest("Invalid Range header: " + rangeHeader);
        }

        long start;
        long end;
        String startPart = spec.substring(0, dash).trim();
        String endPart = spec.substring(dash + 1).trim();

        try {
            if (startPart.isEmpty()) {
                if (endPart.isEmpty()) {
                    throw DavException.badRequest("Invalid Range header: " + rangeHeader);
                }
                long suffix = Long.parseLong(endPart);
                if (suffix <= 0) {
                    ctx.response()
                            .setStatusCode(416)
                            .putHeader("Content-Range", "bytes */" + total)
                            .end();
                    return;
                }
                start = Math.max(0L, total - suffix);
                end = total - 1;
            } else {
                start = Long.parseLong(startPart);
                end = endPart.isEmpty() ? total - 1 : Math.min(Long.parseLong(endPart), total - 1);
            }
        } catch (NumberFormatException e) {
            throw DavException.badRequest("Invalid Range header: " + rangeHeader);
        }

        if (start < 0 || start >= total || end < start) {
            ctx.response()
                    .setStatusCode(416)
                    .putHeader("Content-Range", "bytes */" + total)
                    .end();
            return;
        }

        long length = end - start + 1;
        InputStream in = content.stream();
        long skipped = 0;
        while (skipped < start) {
            long s = in.skip(start - skipped);
            if (s <= 0) {
                if (in.read() == -1) {
                    break;
                }
                s = 1;
            }
            skipped += s;
        }

        var res = ctx.response()
                .setStatusCode(206)
                .putHeader("Content-Type", content.contentType())
                .putHeader("ETag", content.etag())
                .putHeader("Last-Modified", DavContext.formatHttpDate(content.lastModifiedAt()))
                .putHeader("Accept-Ranges", "bytes")
                .putHeader("Content-Range", "bytes " + start + "-" + end + "/" + total)
                .putHeader("Content-Length", String.valueOf(length));
        HttpStreamUtil.applyActiveContentSandboxHeaders(res, content.contentType(), node.displayName());

        long written = HttpStreamUtil.streamWithBackpressure(in, res, length);
        metrics.recordDownloadBytes("WEBDAV", written);
        res.end();
    }

    private static String renderHtmlDirectory(DavNode dir, List<DavNode> children) {
        String safePath = escapeHtml(dir.path().value());
        StringBuilder sb = new StringBuilder();
        sb.append("<!DOCTYPE html><html><head><meta charset=\"UTF-8\"><title>WebDAV ")
                .append(safePath)
                .append("</title></head><body><h2>Index of ")
                .append(safePath)
                .append("</h2><ul>");
        if (!dir.path().isRoot()) {
            sb.append("<li><a href=\"").append(escapeHtml(dir.path().parent().toHref(true))).append("\">../</a></li>");
        }
        for (DavNode child : children) {
            sb.append("<li><a href=\"")
                    .append(escapeHtml(child.path().toHref(child.isCollection())))
                    .append("\">")
                    .append(escapeHtml(child.displayName()))
                    .append(child.isCollection() ? "/" : "")
                    .append("</a></li>");
        }
        sb.append("</ul></body></html>");
        return sb.toString();
    }

    private static String escapeHtml(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        return text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }

    private static boolean isVirtualSystemFile(DavNode node) {
        return node.customProperties() != null
                && "true".equalsIgnoreCase(node.customProperties().get(FolderWritePolicy.PROP_INTERNAL_VIRTUAL_INFO));
    }

    static boolean matchesIfRange(String ifRangeHeader, String currentEtag, java.time.Instant lastModified) {
        if (ifRangeHeader == null || ifRangeHeader.isBlank()) {
            return true;
        }
        String trimmed = ifRangeHeader.trim();
        if (trimmed.startsWith("\"") || trimmed.startsWith("W/") || trimmed.startsWith("w/")) {
            // RFC 9110 §13.1.5 requires strong comparison for ETag in If-Range (weak ETags must not match)
            if (trimmed.startsWith("W/") || trimmed.startsWith("w/")) {
                return false;
            }
            return currentEtag != null && trimmed.equals(currentEtag.trim());
        }
        if (lastModified != null) {
            String formatted = DavContext.formatHttpDate(lastModified);
            return trimmed.equals(formatted);
        }
        return false;
    }

    static boolean matchesIfNoneMatch(String ifNoneMatchHeader, String currentEtag) {
        if (ifNoneMatchHeader == null || ifNoneMatchHeader.isBlank() || currentEtag == null || currentEtag.isBlank()) {
            return false;
        }
        String normalizedCurrent = normalizeWeakEtag(currentEtag);
        for (String candidate : ifNoneMatchHeader.split(",")) {
            String trimmed = candidate.trim();
            if ("*".equals(trimmed) || normalizedCurrent.equals(normalizeWeakEtag(trimmed))) {
                return true;
            }
        }
        return false;
    }

    private static String normalizeWeakEtag(String etag) {
        String s = etag.trim();
        if (s.startsWith("W/") || s.startsWith("w/")) {
            s = s.substring(2).trim();
        }
        return s;
    }
}
