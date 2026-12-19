package nl.ecm.gateway.protocol.wopi;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;

/**
 * URL-safe Base64 codec mapping a {@link DavPath} to a WOPI {@code file_id}.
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
            return DavPath.of(new String(decoded, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw DavException.badRequest("Invalid WOPI file_id: " + fileId);
        }
    }
}
