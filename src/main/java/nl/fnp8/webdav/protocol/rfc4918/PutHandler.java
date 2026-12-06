package nl.fnp8.webdav.protocol.rfc4918;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.lock.DavLock;
import nl.fnp8.webdav.protocol.lock.LockManager;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.VersioningPolicy;

/**
 * RFC 4918 §9.7 {@code PUT} with streamed upload body, lock enforcement, and
 * MS-WDVME {@code X-MSDAVEXTLockTimeout} atomic lock-on-PUT support for Windows 11 Explorer.
 */
@ApplicationScoped
public class PutHandler implements WebDavMethodHandler {

    private static final Pattern SECOND_PATTERN = Pattern.compile("Second-(\\d+)", Pattern.CASE_INSENSITIVE);

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.PUT;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public boolean streamsRequestBody() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) throws Exception {
        Set<String> lockTokens = ctx.submittedLockTokens();
        lockManager.assertUnlockedOrTokenValid(ctx.path(), lockTokens);
        lockManager.assertUnlockedOrTokenValid(ctx.path().parent(), lockTokens);

        Optional<DavNode> existing = ctx.repository().find(ctx.principal(), ctx.path());
        String contentType = ctx.header("Content-Type");
        long length = ctx.requestBodyLength();

        DavDocument saved;
        long effectiveLength = length;
        try (InputStream rawBody = ctx.openRequestBodyStream()) {
            InputStream effectiveBody = rawBody;
            String effectiveContentType = contentType;
            if (isMsDavExtPrefixEncoded(contentType)) {
                UnwrappedPayload unwrapped = unwrapMsDavExtPrefixEncoded(rawBody, length);
                effectiveBody = unwrapped.stream();
                effectiveLength = unwrapped.contentLength();
                effectiveContentType = null; // derive real MIME type from file extension
            }
            saved = ctx.repository().putDocument(
                    ctx.principal(),
                    ctx.path(),
                    effectiveBody,
                    effectiveLength,
                    effectiveContentType,
                    ctx.submittedLockToken().orElse(null)
            );
        }

        if (effectiveLength > 0 && !lockTokens.isEmpty()) {
            lockManager.markModified(ctx.path(), lockTokens);
        }

        int status = existing.isPresent() ? 204 : 201;
        var res = ctx.response()
                .setStatusCode(status)
                .putHeader("ETag", saved.etag());

        // MS-WDVME §2.2.2: Windows 11 Mini-Redirector sends X-MSDAVEXTLockTimeout on PUT
        // expecting an atomic lock + Lock-Token response header when X-MSDAVEXT: 1 is advertised.
        String msLockTimeout = ctx.header("X-MSDAVEXTLockTimeout");
        if (ctx.config().msWdvmeEnabled()
                && msLockTimeout != null
                && !msLockTimeout.isBlank()
                && lockManager.activeLocksFor(ctx.path()).isEmpty()) {
            long timeoutSeconds = parseTimeoutSeconds(msLockTimeout);
            DavLock lock = lockManager.acquire(
                    ctx.path(),
                    "exclusive",
                    "0",
                    ctx.principal().username(),
                    timeoutSeconds,
                    ctx.principal().username()
            );
            if (ctx.repository().versioningPolicy() == VersioningPolicy.LOCK_BASED && !saved.checkedOut()) {
                ctx.versionRepository().ifPresent(vr -> vr.checkout(ctx.principal(), ctx.path()));
            }
            res.putHeader("Lock-Token", "<" + lock.token() + ">");
            res.putHeader("X-MSDAVEXTLockTimeout", "Second-" + timeoutSeconds);
        }

        res.end();
    }

    private static long parseTimeoutSeconds(String header) {
        Matcher m = SECOND_PATTERN.matcher(header);
        if (m.find()) {
            try {
                return Math.max(60L, Math.min(Long.parseLong(m.group(1)), 86400L));
            } catch (NumberFormatException ignore) {
            }
        }
        return 3600L;
    }

    private static boolean isMsDavExtPrefixEncoded(String contentType) {
        return contentType != null
                && contentType.toLowerCase(Locale.ROOT).contains("multipart/msdavextprefixencoded");
    }

    /**
     * Unwraps Microsoft Windows Mini-Redirector's {@code multipart/MSDAVEXTPrefixEncoded} envelope
     * (MS-WDVME §2.2.4.1):
     * {@code <16-hex propLen><propLen bytes of DAV:propertyupdate XML + '#' padding><16-hex fileLen><fileLen raw bytes>}.
     */
    private static UnwrappedPayload unwrapMsDavExtPrefixEncoded(InputStream in, long totalLength) throws IOException {
        if (totalLength < 32) {
            throw new DavException(415, "Invalid MSDAVEXTPrefixEncoded payload (too short)");
        }
        long propLen = readHex16(in);
        if (propLen < 0 || 16L + propLen + 16L > totalLength) {
            throw new DavException(415, "Invalid MSDAVEXTPrefixEncoded property length: " + propLen);
        }
        skipFully(in, propLen);
        long fileLen = readHex16(in);
        if (fileLen < 0 || 16L + propLen + 16L + fileLen != totalLength) {
            throw new DavException(415, "Invalid MSDAVEXTPrefixEncoded file length: " + fileLen);
        }
        return new UnwrappedPayload(in, fileLen);
    }

    private static long readHex16(InputStream in) throws IOException {
        byte[] buf = in.readNBytes(16);
        if (buf.length < 16) {
            throw new EOFException("Unexpected EOF reading 16-byte MSDAVEXTPrefixEncoded length");
        }
        String hex = new String(buf, StandardCharsets.US_ASCII).trim();
        try {
            return Long.parseUnsignedLong(hex, 16);
        } catch (NumberFormatException e) {
            throw new DavException(415, "Invalid hex length in MSDAVEXTPrefixEncoded: " + hex);
        }
    }

    private static void skipFully(InputStream in, long bytes) throws IOException {
        long remaining = bytes;
        byte[] discard = new byte[4096];
        while (remaining > 0) {
            int n = in.read(discard, 0, (int) Math.min(discard.length, remaining));
            if (n == -1) {
                throw new EOFException("Unexpected EOF skipping MSDAVEXTPrefixEncoded property block");
            }
            remaining -= n;
        }
    }

    private record UnwrappedPayload(InputStream stream, long contentLength) {
    }
}
