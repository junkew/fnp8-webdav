package nl.ecm.gateway.core.upload;

import java.time.Instant;
import java.util.Objects;

/**
 * Descriptor for a single staged chunk inside a WebDAV chunked upload transfer.
 */
public record UploadedChunk(
        String name,
        long sizeBytes,
        String sha256Hex,
        String etag,
        Instant lastModifiedAt
) {

    public UploadedChunk {
        Objects.requireNonNull(name, "name");
        if (sizeBytes < 0L) {
            throw new IllegalArgumentException("Chunk sizeBytes must be >= 0");
        }
        lastModifiedAt = lastModifiedAt == null ? Instant.now() : lastModifiedAt;
        etag = (etag == null || etag.isBlank())
                ? "\"chunk-" + sizeBytes + "-" + lastModifiedAt.toEpochMilli() + "\""
                : etag;
    }
}
