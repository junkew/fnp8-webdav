package nl.ecm.gateway.core.domain;

import java.time.Instant;
import java.util.Map;

/**
 * Represents a collection ECM resource (Folder).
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
