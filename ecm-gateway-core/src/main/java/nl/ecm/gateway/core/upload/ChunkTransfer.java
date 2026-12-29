package nl.ecm.gateway.core.upload;

import java.time.Instant;
import java.util.Objects;

/**
 * Metadata for an in-progress Nextcloud/ownCloud-style WebDAV chunked upload transfer staged under
 * {@code /dav/uploads/{user}/{transfer-id}}.
 */
public record ChunkTransfer(
        String transferId,
        String ownerUserId,
        long expectedTotalLength,
        String expectedChecksum,
        String contentType,
        Instant createdAt,
        Instant lastModifiedAt,
        Instant expiresAt
) {

    public ChunkTransfer {
        Objects.requireNonNull(transferId, "transferId");
        Objects.requireNonNull(ownerUserId, "ownerUserId");
        Instant now = Instant.now();
        createdAt = createdAt == null ? now : createdAt;
        lastModifiedAt = lastModifiedAt == null ? createdAt : lastModifiedAt;
        expiresAt = expiresAt == null ? lastModifiedAt.plusSeconds(7200L) : expiresAt;
    }

    public boolean isExpired(Instant now) {
        return expiresAt != null && expiresAt.isBefore(now);
    }
}
