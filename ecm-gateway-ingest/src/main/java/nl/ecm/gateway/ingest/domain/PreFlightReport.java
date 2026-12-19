package nl.ecm.gateway.ingest.domain;

import java.util.List;

/**
 * Result of an offline Pre-Flight (Dry-Run) validation pass executed before writing any bytes to the ECM.
 */
public record PreFlightReport(
        int totalFolders,
        int totalFiles,
        int matchedSidecars,
        int missingSidecars,
        int orphanSidecars,
        int invalidSidecars,
        int checksumMismatches,
        long totalBytes,
        List<PreFlightIssue> issues
) {

    public record PreFlightIssue(String severity, String relativePath, String code, String message) {
    }

    public boolean hasBlockingErrors() {
        return invalidSidecars > 0 || checksumMismatches > 0;
    }
}
