package nl.ecm.gateway.protocol.webdav;

import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

import nl.ecm.gateway.core.domain.DavException;

/**
 * Decodes Microsoft Windows Mini-Redirector's {@code multipart/MSDAVEXTPrefixEncoded} envelope
 * (MS-WDVME §2.2.4.1):
 * {@code <16-hex propLen><propLen bytes of DAV:propertyupdate XML + '#' padding><16-hex fileLen><fileLen raw bytes>}.
 */
public final class MsDavExtEnvelopeUnwrapper {

    private MsDavExtEnvelopeUnwrapper() {
    }

    public static boolean isEncoded(String contentType) {
        return contentType != null
                && contentType.toLowerCase(Locale.ROOT).contains("multipart/msdavextprefixencoded");
    }

    public static UnwrappedPayload unwrap(InputStream in, long totalLength) throws IOException {
        if (totalLength < 32) {
            throw new DavException(415, "Invalid MSDAVEXTPrefixEncoded payload (too short)");
        }
        long propLen = readHex16(in);
        // Subtract instead of adding so huge unsigned/signed 64-bit propLen cannot overflow
        if (propLen < 0 || propLen > totalLength - 32L) {
            throw new DavException(415, "Invalid MSDAVEXTPrefixEncoded property length: " + propLen);
        }
        skipFully(in, propLen);
        long fileLen = readHex16(in);
        long expectedFileLen = totalLength - 32L - propLen;
        if (fileLen < 0 || fileLen != expectedFileLen) {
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

    public record UnwrappedPayload(InputStream stream, long contentLength) {
    }
}
