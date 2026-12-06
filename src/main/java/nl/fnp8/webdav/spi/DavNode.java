package nl.fnp8.webdav.spi;

import java.time.Instant;
import java.util.Map;

/**
 * Common representation of a WebDAV resource (collection/folder or document/file).
 */
public sealed interface DavNode permits DavCollection, DavDocument {

    DavPath path();

    String id();

    String displayName();

    boolean isCollection();

    Instant createdAt();

    Instant lastModifiedAt();

    String etag();

    /**
     * Custom / dead / FileNet-specific properties keyed by qualified XML name.
     */
    Map<DavPropertyName, String> customProperties();
}
