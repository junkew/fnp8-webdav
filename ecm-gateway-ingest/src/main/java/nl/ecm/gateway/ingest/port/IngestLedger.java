package nl.ecm.gateway.ingest.port;

import java.util.List;
import java.util.Optional;

import nl.ecm.gateway.ingest.domain.IngestLedgerEntry;
import nl.ecm.gateway.ingest.domain.IngestStatus;

/**
 * Checkpoint persistence port enabling crash-safe, idempotent restarts of multi-terabyte
 * archival ingest runs (file-backed JSONL for local/PoC runs, JDBC/PostgreSQL for 30 TB production).
 */
public interface IngestLedger {

    Optional<IngestLedgerEntry> find(String sourceRelativePath);

    void record(IngestLedgerEntry entry);

    List<IngestLedgerEntry> allEntries();

    default boolean isAlreadyIngested(String sourceRelativePath, String sha256) {
        return find(sourceRelativePath)
                .filter(e -> e.status() == IngestStatus.INGESTED)
                .filter(e -> sha256 != null && sha256.equalsIgnoreCase(e.sha256()))
                .isPresent();
    }
}
