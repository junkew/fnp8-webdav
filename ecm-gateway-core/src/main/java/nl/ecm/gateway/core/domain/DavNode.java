package nl.ecm.gateway.core.domain;

import java.time.Instant;
import java.util.Map;

/**
 * Common sealed hierarchy for ECM repository nodes (folders/collections and documents).
 */
public sealed interface DavNode permits DavCollection, DavDocument {

    DavPath path();

    String id();

    String displayName();

    Instant createdAt();

    Instant lastModifiedAt();

    String etag();

    boolean isCollection();

    Map<DavPropertyName, String> customProperties();
}
