package nl.fnp8.webdav.spi;

import java.time.Instant;
import java.util.Map;

/**
 * Represents a WebDAV collection (FileNet {@code Folder}).
 */
public record DavCollection(
        DavPath path,
        String id,
        String displayName,
        Instant createdAt,
        Instant lastModifiedAt,
        String etag,
        Map<DavPropertyName, String> customProperties
) implements DavNode {

    public DavCollection {
        customProperties = customProperties == null ? Map.of() : Map.copyOf(customProperties);
    }

    @Override
    public boolean isCollection() {
        return true;
    }
}
