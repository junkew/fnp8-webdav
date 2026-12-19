package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;

/**
 * RFC 9110 / RFC 4918 {@code GET} with chunked streaming and HTTP {@code Range} ({@code 206 Partial Content}) support.
 */
@ApplicationScoped
public class GetHandler implements WebDavMethodHandler {

    private static final int CHUNK_SIZE = 64 * 1024;
    private static final Set<String> ACTIVE_BROWSER_MIME_TYPES = Set.of(
            "text/html",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/javascript",
            "application/javascript",
            "application/ecmascript"
    );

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

        if (matchesIfNoneMatch(ctx.header("If-None-Match"), node.etag())) {
            ctx.response()
                    .setStatusCode(304)
                    .putHeader("ETag", node.etag())
                    .putHeader("Last-Modified", DavContext.formatHttpDate(node.lastModifiedAt()))
                    .end();
            return;
        }

        try (DavContentStream content = ctx.repository().openContent(ctx.principal(), node.path())) {
            long total = content.contentLength();
            String rangeHeader = ctx.header("Range");

            if (rangeHeader != null && rangeHeader.startsWith("bytes=") && total > 0) {
                streamByteRange(ctx, content, rangeHeader, total);
                return;
            }

            var res = ctx.response()
                    .setStatusCode(200)
                    .putHeader("Content-Type", content.contentType())
                    .putHeader("ETag", content.etag())
                    .putHeader("Last-Modified", DavContext.formatHttpDate(content.lastModifiedAt()))
                    .putHeader("Accept-Ranges", "bytes");
            applyDownloadSandboxHeaders(res, content.contentType(), node.displayName());

            if (total >= 0) {
                res.putHeader("Content-Length", String.valueOf(total));
            } else {
                res.setChunked(true);
            }

            streamBytes(content.stream(), res, Long.MAX_VALUE);
            res.end();
        }
    }

    private void streamByteRange(DavContext ctx, DavContentStream content, String rangeHeader, long total) throws Exception {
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

        if (startPart.isEmpty()) {
            long suffix = Long.parseLong(endPart);
            start = Math.max(0L, total - suffix);
            end = total - 1;
        } else {
            start = Long.parseLong(startPart);
            end = endPart.isEmpty() ? total - 1 : Math.min(Long.parseLong(endPart), total - 1);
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

        streamBytes(in, res, length);
        res.end();
    }

    private static void streamBytes(InputStream in, io.vertx.core.http.HttpServerResponse res, long maxBytes) throws Exception {
        byte[] buf = new byte[CHUNK_SIZE];
        long remaining = maxBytes;
        while (remaining > 0) {
            int toRead = (int) Math.min(buf.length, remaining);
            int read = in.read(buf, 0, toRead);
            if (read == -1) {
                break;
            }
            byte[] slice = (read == buf.length) ? buf.clone() : java.util.Arrays.copyOf(buf, read);
            res.write(Buffer.buffer(slice));
            remaining -= read;
        }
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

    private static void applyDownloadSandboxHeaders(
            io.vertx.core.http.HttpServerResponse res,
            String contentType,
            String fileName
    ) {
        if (!isActiveBrowserContent(contentType, fileName)) {
            return;
        }
        String safeName = fileName == null ? "download" : fileName.replaceAll("[^A-Za-z0-9._\\- ]", "_");
        res.putHeader("Content-Disposition", "attachment; filename=\"" + safeName + "\"");
        res.putHeader("Content-Security-Policy", "sandbox");
    }

    private static boolean isActiveBrowserContent(String contentType, String fileName) {
        if (contentType != null) {
            String baseMime = contentType.split(";")[0].trim().toLowerCase(Locale.ROOT);
            if (ACTIVE_BROWSER_MIME_TYPES.contains(baseMime)) {
                return true;
            }
        }
        if (fileName != null) {
            String lower = fileName.toLowerCase(Locale.ROOT);
            return lower.endsWith(".html") || lower.endsWith(".htm")
                    || lower.endsWith(".xhtml") || lower.endsWith(".svg")
                    || lower.endsWith(".js") || lower.endsWith(".mjs");
        }
        return false;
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
