package nl.ecm.gateway.ingest.cli;

import java.nio.file.Path;

import nl.ecm.gateway.backend.filesystem.LocalFileSystemDavRepository;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.ingest.domain.IngestReport;
import nl.ecm.gateway.ingest.domain.PreFlightReport;
import nl.ecm.gateway.ingest.engine.BulkIngestEngine;
import nl.ecm.gateway.ingest.ledger.JsonFileIngestLedger;

/**
 * Standalone CLI runner for MDTO/sidecar Pre-Flight dry-runs and 2-phase bulk ingest, returning
 * standard Kubernetes Job exit codes ({@code 0} = clean success, {@code 1} = failures/invalid
 * pre-flight, {@code 2} = quarantined items when {@code --fail-on-quarantine} is enabled).
 */
public final class BulkIngestMain {

    private BulkIngestMain() {
    }

    public static void main(String[] args) throws Exception {
        int exitCode = run(args);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    public static int run(String[] args) throws Exception {
        Path sourceDir = Path.of("ecm-gateway-ingest", "sample-ingest-data", "Gemeente-Archief-2026");
        Path sandboxDir = Path.of("sandbox-data");
        Path ledgerFile = Path.of("sandbox-data", ".ecm-meta", "ingest-ledger.jsonl");
        String targetFolder = "/Gemeente-Archief-2026";
        boolean dryRunOnly = false;
        boolean failOnQuarantine = false;
        boolean requireSidecar = false;
        int concurrency = 4;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--source" -> sourceDir = Path.of(args[++i]);
                case "--sandbox" -> sandboxDir = Path.of(args[++i]);
                case "--target" -> targetFolder = args[++i];
                case "--ledger" -> ledgerFile = Path.of(args[++i]);
                case "--concurrency" -> concurrency = Integer.parseInt(args[++i]);
                case "--dry-run" -> dryRunOnly = true;
                case "--fail-on-quarantine" -> failOnQuarantine = true;
                case "--require-sidecar" -> requireSidecar = true;
                default -> {
                }
            }
        }

        BulkIngestEngine engine = new BulkIngestEngine();
        System.out.println("=== PRE-FLIGHT DRY-RUN ===");
        System.out.println("Bronmap : " + sourceDir.toAbsolutePath());
        PreFlightReport pre = engine.preFlight(sourceDir, true);
        System.out.printf("Mappen=%d, Bestanden=%d (%.1f KB), Sidecars=%d, Ontbrekend=%d, Wees=%d, Ongeldig=%d, ChecksumFouten=%d%n",
                pre.totalFolders(), pre.totalFiles(), pre.totalBytes() / 1024.0,
                pre.matchedSidecars(), pre.missingSidecars(), pre.orphanSidecars(),
                pre.invalidSidecars(), pre.checksumMismatches());
        for (PreFlightReport.PreFlightIssue issue : pre.issues()) {
            System.out.printf("  [%s] %s (%s): %s%n",
                    issue.severity(), issue.relativePath(), issue.code(), issue.message());
        }

        if (dryRunOnly) {
            return (pre.invalidSidecars() > 0 || pre.checksumMismatches() > 0) ? 1 : 0;
        }

        System.out.println("\n=== 2-FASEN BULK INGEST ===");
        LocalFileSystemDavRepository repo = new LocalFileSystemDavRepository();
        repo.setRootDirOverride(sandboxDir);
        repo.setVersioningPolicyOverride(VersioningPolicy.AUTO_VERSION);
        JsonFileIngestLedger ledger = new JsonFileIngestLedger(ledgerFile);
        GatewayPrincipal operator = GatewayPrincipal.serviceAccount("bulk-ingest-cli");

        IngestReport report = engine.ingest(
                sourceDir,
                DavPath.of(targetFolder),
                repo,
                operator,
                ledger,
                new BulkIngestEngine.IngestOptions(concurrency, true, requireSidecar, true)
        );
        System.out.printf("Klaar in %d ms: Mappen=%d, Geïmporteerd=%d, Overgeslagen(idempotent)=%d, Quarantaine=%d, Fouten=%d, Bytes=%d%n",
                report.durationMillis(), report.foldersCreated(), report.filesIngested(),
                report.filesSkippedIdempotent(), report.filesQuarantined(), report.filesFailed(),
                report.totalBytesIngested());
        System.out.println("Ledger  : " + ledgerFile.toAbsolutePath());

        if (report.filesFailed() > 0) {
            return 1;
        }
        if (failOnQuarantine && report.filesQuarantined() > 0) {
            return 2;
        }
        return 0;
    }
}
