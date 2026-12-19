package nl.ecm.gateway.ingest.domain;

/**
 * Lifecycle state of a single file or folder item in the persistent {@code IngestLedger}.
 */
public enum IngestStatus {
    PENDING,
    VALIDATED,
    INGESTED,
    SKIPPED_ALREADY_INGESTED,
    QUARANTINED,
    FAILED
}
