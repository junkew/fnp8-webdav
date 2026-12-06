package nl.fnp8.webdav.spi;

import java.time.Instant;
import java.util.Map;

/**
 * Represents a WebDAV non-collection resource (FileNet {@code Document}).
 */
public record DavDocument(
        DavPath path,
        String id,
        String displayName,
        String contentType,
        long contentLength,
        Instant createdAt,
        Instant lastModifiedAt,
        String etag,
        String versionLabel,
        boolean checkedOut,
        Map<DavPropertyName, String> customProperties
) implements DavNode {

    public DavDocument {
        contentType = (contentType == null || contentType.isBlank()) ? "application/octet-stream" : contentType;
        customProperties = customProperties == null ? Map.of() : Map.copyOf(customProperties);
    }

    @Override
    public boolean isCollection() {
        return false;
    }
}
