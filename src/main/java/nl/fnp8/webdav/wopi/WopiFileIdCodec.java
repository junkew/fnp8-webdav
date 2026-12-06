package nl.fnp8.webdav.wopi;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavPath;

/**
 * URL-safe Base64 codec mapping a {@link DavPath} to a WOPI {@code file_id} (alphanumeric, {@code -}, {@code _})
 * that works identically across both FileNet P8 and InMemory repositories.
 */
public final class WopiFileIdCodec {

    private WopiFileIdCodec() {
    }

    public static String encode(DavPath path) {
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(path.value().getBytes(StandardCharsets.UTF_8));
    }

    public static DavPath decode(String fileId) {
        if (fileId == null || fileId.isBlank()) {
            throw DavException.badRequest("Missing WOPI file_id");
        }
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(fileId);
            String rawPath = new String(decoded, StandardCharsets.UTF_8);
            return DavPath.of(rawPath);
        } catch (IllegalArgumentException e) {
            throw DavException.badRequest("Invalid WOPI file_id: " + fileId);
        }
    }
}
