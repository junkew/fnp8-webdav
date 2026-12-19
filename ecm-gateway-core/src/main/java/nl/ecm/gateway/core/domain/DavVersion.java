package nl.ecm.gateway.core.domain;

import java.time.Instant;

/**
 * Immutable snapshot of a single document version for RFC 3253 {@code DAV:version-tree}.
 */
public record DavVersion(
        String versionId,
        String versionLabel,
        int majorVersion,
        int minorVersion,
        Instant createdAt,
        String creator,
        long contentLength,
        String contentType,
        boolean currentVersion,
        boolean reservation
) {
}
