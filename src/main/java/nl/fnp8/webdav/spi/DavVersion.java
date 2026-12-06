package nl.fnp8.webdav.spi;

import java.time.Instant;

/**
 * Represents a single version in a document's version history (RFC 3253 DeltaV / FileNet {@code VersionSeries}).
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
