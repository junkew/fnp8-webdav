package nl.ecm.gateway.ingest;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;

import nl.ecm.gateway.backend.filesystem.LocalFileSystemDavRepository;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.ingest.cli.BulkIngestMain;
import nl.ecm.gateway.ingest.domain.CanonicalIngestMetadata;
import nl.ecm.gateway.ingest.domain.IngestLedgerEntry;
import nl.ecm.gateway.ingest.domain.IngestReport;
import nl.ecm.gateway.ingest.domain.IngestStatus;
import nl.ecm.gateway.ingest.engine.BulkIngestEngine;
import nl.ecm.gateway.ingest.ledger.JsonFileIngestLedger;
import nl.ecm.gateway.ingest.sidecar.MdtoJsonSidecarParser;
import nl.ecm.gateway.ingest.sidecar.MdtoXmlSidecarParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests TB-scale enterprise hardening in {@code ecm-gateway-ingest}: MDTO 1.0 BOM + nested
 * {@code <begripLabel>} parsing, SHA-512 checksum support, crash-corrupted JSONL ledger recovery,
 * single-pass upload, and Kubernetes Job exit codes.
 */
class BulkIngestHardeningTest {

    @Test
    void mdtoXmlParserStripsUtf8BomAndExtractsBegripLabelCleanly() {
        String xmlWithBom = "\uFEFF<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                + "<mdto xmlns=\"https://www.nationaalarchief.nl/mdto\">"
                + "  <identificatie><identificatieKenmerk>NL-2026-001</identificatieKenmerk></identificatie>"
                + "  <naam>Besluit.pdf</naam>"
                + "  <aggregatieniveau><begripLabel>Archiefstuk</begripLabel><begripCode>ARCH-1</begripCode></aggregatieniveau>"
                + "  <beperkingGebruik><beperkingGebruikType><begripLabel>Vertrouwelijk</begripLabel></beperkingGebruikType></beperkingGebruik>"
                + "  <checksum><checksumAlgoritme><begripLabel>SHA-512</begripLabel></checksumAlgoritme>"
                + "  <checksumWaarde>deadbeef</checksumWaarde></checksum>"
                + "</mdto>";
        byte[] bytes = xmlWithBom.getBytes(StandardCharsets.UTF_8);
        MdtoXmlSidecarParser parser = new MdtoXmlSidecarParser();

        Path fakePath = Path.of("Besluit.pdf.mdto");
        assertTrue(parser.supports(fakePath, bytes));
        CanonicalIngestMetadata meta = parser.parse(fakePath, bytes);
        assertEquals("NL-2026-001", meta.sourceId());
        assertEquals("Archiefstuk", meta.aggregationLevel());
        assertEquals("Vertrouwelijk", meta.confidentiality());
        assertEquals("SHA-512", meta.checksumAlgorithm());
    }

    @Test
    void mdtoJsonParserStripsUtf8BomAndEngineVerifiesSha512Checksum(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("src");
        Path sandbox = tempDir.resolve("sandbox");
        Path ledgerPath = tempDir.resolve("ledger.jsonl");
        Files.createDirectories(source);

        Path doc = source.resolve("rapport.txt");
        Files.writeString(doc, "SHA-512 gecontroleerd archiefstuk", StandardCharsets.UTF_8);
        String sha512 = BulkIngestEngine.computeDigest(doc, "SHA-512");

        String jsonWithBom = "\uFEFF{\"identificatieKenmerk\":\"DOC-512\",\"naam\":\"rapport.txt\","
                + "\"checksum\":{\"checksumAlgoritme\":\"SHA-512\",\"checksumWaarde\":\"" + sha512 + "\"}}";
        Path sidecar = source.resolve("rapport.txt.mdto");
        Files.writeString(sidecar, jsonWithBom, StandardCharsets.UTF_8);

        assertTrue(new MdtoJsonSidecarParser().supports(sidecar, Files.readAllBytes(sidecar)));

        // Also add a sidecar-less file to exercise fast single-pass DigestInputStream upload
        Files.writeString(source.resolve("plain.txt"), "Zonder sidecar single-pass", StandardCharsets.UTF_8);

        LocalFileSystemDavRepository repo = new LocalFileSystemDavRepository();
        repo.setRootDirOverride(sandbox);
        repo.setVersioningPolicyOverride(VersioningPolicy.AUTO_VERSION);

        BulkIngestEngine engine = new BulkIngestEngine();
        IngestReport report = engine.ingest(
                source,
                DavPath.of("/Archief"),
                repo,
                GatewayPrincipal.serviceAccount("ingest-test"),
                new JsonFileIngestLedger(ledgerPath),
                BulkIngestEngine.IngestOptions.defaults()
        );
        assertEquals(2, report.filesIngested());
        assertEquals(0, report.filesQuarantined());
        assertEquals(0, report.filesFailed());
    }

    @Test
    void jsonFileIngestLedgerRecoversCleanlyFromTruncatedCrashLine(@TempDir Path tempDir) throws Exception {
        Path ledgerFile = tempDir.resolve("crash-ledger.jsonl");
        JsonFileIngestLedger writer = new JsonFileIngestLedger(ledgerFile);
        writer.record(new IngestLedgerEntry(
                "ok.pdf", "/Archief/ok.pdf", "ID-1", "abc123", 100L,
                IngestStatus.INGESTED, "{OBJ-1}", "", Instant.now()
        ));
        // Simulate abrupt power loss / pod OOMKILL leaving a truncated JSON tail line
        Files.writeString(ledgerFile, "{\"sourceRelativePath\":\"half-written.pdf\",\"stat",
                StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.APPEND);

        JsonFileIngestLedger recovered = new JsonFileIngestLedger(ledgerFile);
        assertEquals(1, recovered.skippedCorruptLines());
        assertTrue(recovered.isAlreadyIngested("ok.pdf", "abc123"));
    }

    @Test
    void bulkIngestMainReturnsNonZeroExitCodeOnInvalidDryRun(@TempDir Path tempDir) throws Exception {
        Path source = tempDir.resolve("bad-src");
        Files.createDirectories(source);
        Files.writeString(source.resolve("doc.txt"), "inhoud", StandardCharsets.UTF_8);
        Files.writeString(source.resolve("doc.txt.mdto"),
                "{\"identificatieKenmerk\":\"ID-BAD\",\"checksumAlgoritme\":\"SHA-256\",\"checksumWaarde\":\"0000\"}",
                StandardCharsets.UTF_8);

        int exitCode = BulkIngestMain.run(new String[]{
                "--source", source.toString(),
                "--dry-run"
        });
        assertEquals(1, exitCode);
    }
}
