package nl.ecm.gateway.ingest;

import java.nio.file.Path;

import nl.ecm.gateway.backend.filesystem.LocalFileSystemDavRepository;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.ingest.domain.CanonicalIngestMetadata;
import nl.ecm.gateway.ingest.domain.IngestReport;
import nl.ecm.gateway.ingest.domain.PreFlightReport;
import nl.ecm.gateway.ingest.engine.BulkIngestEngine;
import nl.ecm.gateway.ingest.ledger.JsonFileIngestLedger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end verification of Pre-Flight validation, 2-phase MDTO JSON &amp; XML bulk ingest,
 * SHA-256 quarantine, raw sidecar preservation, and idempotent restart via {@link JsonFileIngestLedger}.
 */
class BulkIngestEngineTest {

    private static final Path SAMPLE_ROOT = Path.of("sample-ingest-data", "Gemeente-Archief-2026");

    @Test
    void preFlightAndTwoPhaseIngestWithIdempotentResumeOnThreeLevelMdtoSample(@TempDir Path tempTarget) throws Exception {
        BulkIngestEngine engine = new BulkIngestEngine();

        // 1. Offline Pre-Flight dry-run
        PreFlightReport pre = engine.preFlight(SAMPLE_ROOT, true);
        assertEquals(6, pre.totalFolders()); // 2 lvl1 + 2 lvl2 + 2 lvl3
        assertEquals(6, pre.totalFiles());   // .docx, .pdf, .zip, .msi, .txt, corrupt .bin
        assertEquals(6, pre.matchedSidecars());
        assertEquals(0, pre.missingSidecars());
        assertEquals(1, pre.orphanSidecars());     // WeesMetadata.pdf.mdto
        assertEquals(0, pre.invalidSidecars());
        assertEquals(1, pre.checksumMismatches()); // Corrupte-Export.bin
        assertTrue(pre.hasBlockingErrors());

        // 2. Run 2-phase Bulk Ingest into LocalFileSystemDavRepository sandbox
        LocalFileSystemDavRepository repo = new LocalFileSystemDavRepository();
        repo.setRootDirOverride(tempTarget.resolve("sandbox"));
        repo.setVersioningPolicyOverride(VersioningPolicy.AUTO_VERSION);

        Path ledgerFile = tempTarget.resolve("ingest-ledger.jsonl");
        JsonFileIngestLedger ledger = new JsonFileIngestLedger(ledgerFile);
        GatewayPrincipal operator = GatewayPrincipal.serviceAccount("ingest-tester");
        DavPath targetRoot = DavPath.of("/Gemeente-Archief-2026");

        IngestReport firstRun = engine.ingest(
                SAMPLE_ROOT, targetRoot, repo, operator, ledger, BulkIngestEngine.IngestOptions.defaults()
        );

        assertEquals(7, firstRun.foldersCreated()); // targetRoot + 6 subfolders
        assertEquals(5, firstRun.filesIngested());  // .docx, .pdf, .zip, .msi, .txt
        assertEquals(0, firstRun.filesSkippedIdempotent());
        assertEquals(1, firstRun.filesQuarantined()); // Corrupte-Export.bin
        assertEquals(0, firstRun.filesFailed());

        // Verify quarantined corrupt binary was NOT written to ECM
        assertTrue(repo.find(operator, DavPath.of("/Gemeente-Archief-2026/02-IT-Beheer/Releases/v2026.1-Client/Corrupte-Export.bin")).isEmpty());

        // Verify MDTO JSON metadata mapped onto DOCX + raw sidecar preserved
        DavNode docx = repo.find(operator, DavPath.of("/Gemeente-Archief-2026/01-Vergunningen/2026-Bouw/Zaak-2026-0042-Hoofdstraat/Aanvraagformulier.docx"))
                .orElseThrow();
        assertEquals("DOC-2026-0042-01", docx.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "IdentificatieKenmerk")));
        assertEquals("JSON", docx.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "Format")));
        assertEquals("Z-2026-0042", docx.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.FILENET_NAMESPACE, "ZaakNummer")));
        assertEquals("Intern", docx.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.FILENET_NAMESPACE, "Vertrouwelijkheid")));
        assertTrue(docx.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "RawSidecar")).contains("Omgevingsvergunning"));

        // Verify MDTO XML metadata mapped onto PDF
        DavNode pdf = repo.find(operator, DavPath.of("/Gemeente-Archief-2026/01-Vergunningen/2026-Bouw/Zaak-2026-0042-Hoofdstraat/Bouwtekening.pdf"))
                .orElseThrow();
        assertEquals("DOC-2026-0042-02", pdf.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "IdentificatieKenmerk")));
        assertEquals("XML", pdf.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "Format")));
        assertEquals("Tekening", pdf.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.FILENET_NAMESPACE, "DocumentType")));

        // Verify binary .zip & .msi were ingested with MDTO metadata
        assertTrue(repo.find(operator, DavPath.of("/Gemeente-Archief-2026/01-Vergunningen/2026-Bouw/Zaak-2026-0042-Hoofdstraat/Bijlagen-Pakket.zip")).isPresent());
        DavNode msi = repo.find(operator, DavPath.of("/Gemeente-Archief-2026/02-IT-Beheer/Releases/v2026.1-Client/EcmClientSetup.msi"))
                .orElseThrow();
        assertEquals("SoftwarePackage", msi.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.FILENET_NAMESPACE, "DocumentType")));

        // Verify root folder.mdto metadata persisted on targetRoot
        DavNode rootFolder = repo.find(operator, targetRoot).orElseThrow();
        assertEquals("AGG-ARCH-2026", rootFolder.customProperties().get(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "IdentificatieKenmerk")));

        // 3. Reload persistent ledger from disk and re-run -> 100% idempotent skip!
        JsonFileIngestLedger reloadedLedger = new JsonFileIngestLedger(ledgerFile);
        IngestReport resumeRun = engine.ingest(
                SAMPLE_ROOT, targetRoot, repo, operator, reloadedLedger, BulkIngestEngine.IngestOptions.defaults()
        );
        assertEquals(0, resumeRun.foldersCreated());
        assertEquals(0, resumeRun.filesIngested());
        assertEquals(5, resumeRun.filesSkippedIdempotent());
        assertEquals(1, resumeRun.filesQuarantined());
        assertFalse(reloadedLedger.allEntries().isEmpty());
    }
}
