package nl.ecm.gateway.protocol.http;

import java.io.InputStream;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpServerResponse;

/**
 * Shared Vert.x HTTP streaming helper with backpressure ({@code writeQueueFull} / {@code drainHandler})
 * and stored-XSS download sandboxing for active browser MIME types.
 */
public final class HttpStreamUtil {

    private static final int CHUNK_SIZE = 64 * 1024;
    private static final long DRAIN_TIMEOUT_SECONDS = 60L;

    private static final Set<String> ACTIVE_BROWSER_MIME_TYPES = Set.of(
            "text/html",
            "application/xhtml+xml",
            "image/svg+xml",
            "text/javascript",
            "application/javascript",
            "application/ecmascript",
            "text/xml",
            "application/xml",
            "application/xslt+xml",
            "text/xsl",
            "multipart/related",
            "message/rfc822"
    );

    private HttpStreamUtil() {
    }

    /**
     * Streams up to {@code maxBytes} from {@code in} to the Vert.x {@link HttpServerResponse} in
     * 64 KB chunks while respecting Netty/Vert.x outbound write-queue backpressure.
     *
     * @return total number of bytes written
     */
    public static long streamWithBackpressure(InputStream in, HttpServerResponse res, long maxBytes) throws Exception {
        byte[] buf = new byte[CHUNK_SIZE];
        long remaining = maxBytes;
        long written = 0L;
        while (remaining > 0) {
            if (res.closed()) {
                break;
            }
            if (res.writeQueueFull()) {
                CompletableFuture<Void> drained = new CompletableFuture<>();
                res.drainHandler(v -> drained.complete(null));
                res.closeHandler(v -> drained.complete(null));
                if (res.writeQueueFull() && !res.closed()) {
                    drained.get(DRAIN_TIMEOUT_SECONDS, TimeUnit.SECONDS);
                }
                if (res.closed()) {
                    break;
                }
            }
            int toRead = (int) Math.min(buf.length, remaining);
            int read = in.read(buf, 0, toRead);
            if (read == -1) {
                break;
            }
            byte[] slice = (read == buf.length) ? buf.clone() : Arrays.copyOf(buf, read);
            res.write(Buffer.buffer(slice));
            remaining -= read;
            written += read;
        }
        return written;
    }

    /**
     * Forces active browser content ({@code .html}, {@code .svg}, {@code .js}, etc.) to download
     * as an attachment under a strict {@code Content-Security-Policy: sandbox} so uploaded files
     * can never execute scripts in the gateway origin.
     */
    public static void applyActiveContentSandboxHeaders(
            HttpServerResponse res,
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

    public static boolean isActiveBrowserContent(String contentType, String fileName) {
        if (contentType != null) {
            String baseMime = contentType.split(";")[0].trim().toLowerCase(Locale.ROOT);
            if (ACTIVE_BROWSER_MIME_TYPES.contains(baseMime)) {
                return true;
            }
        }
        if (fileName != null) {
            String lower = fileName.toLowerCase(Locale.ROOT);
            return lower.endsWith(".html") || lower.endsWith(".htm") || lower.endsWith(".shtml")
                    || lower.endsWith(".xhtml") || lower.endsWith(".svg")
                    || lower.endsWith(".js") || lower.endsWith(".mjs")
                    || lower.endsWith(".xml") || lower.endsWith(".xsl") || lower.endsWith(".xslt")
                    || lower.endsWith(".mht") || lower.endsWith(".mhtml");
        }
        return false;
    }
}
