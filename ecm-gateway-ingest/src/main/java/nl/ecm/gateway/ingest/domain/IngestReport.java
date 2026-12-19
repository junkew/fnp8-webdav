package nl.ecm.gateway.ingest.domain;

import java.util.List;

/**
 * Summary report of a 2-phase bulk ingest run.
 */
public record IngestReport(
        int foldersCreated,
        int filesIngested,
        int filesSkippedIdempotent,
        int filesQuarantined,
        int filesFailed,
        long totalBytesIngested,
        long durationMillis,
        List<IngestLedgerEntry> entries
) {
}
