package nl.ecm.gateway.ingest.domain;

import java.time.Instant;

/**
 * Immutable checkpoint row persisted in the {@code IngestLedger} to guarantee idempotent,
 * crash-safe resumability across multi-terabyte archival imports.
 */
public record IngestLedgerEntry(
        String sourceRelativePath,
        String targetDavPath,
        String sourceId,
        String sha256,
        long byteSize,
        IngestStatus status,
        String ecmObjectId,
        String errorReason,
        Instant updatedAt
) {
}
