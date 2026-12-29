package nl.ecm.gateway.ingest.ledger;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.json.CoreJson;
import nl.ecm.gateway.ingest.domain.IngestLedgerEntry;
import nl.ecm.gateway.ingest.domain.IngestStatus;
import nl.ecm.gateway.ingest.port.IngestLedger;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Crash-safe append-only NDJSON (JSON Lines) persistent {@link IngestLedger}.
 *
 * <p>Uses {@link ReentrantLock} (zero virtual-thread carrier pinning), streams lines via
 * {@link BufferedReader} instead of buffering the full file into heap, and tolerates a truncated
 * trailing JSON line after an abrupt crash/pod-kill so resumable bulk runs never fail on restart.
 */
public class JsonFileIngestLedger implements IngestLedger {

    private static final Logger LOG = LoggerFactory.getLogger(JsonFileIngestLedger.class);

    private final Path ledgerFile;
    private final ReentrantLock lock = new ReentrantLock();
    private final Map<String, IngestLedgerEntry> latestBySourcePath = new LinkedHashMap<>();
    private int skippedCorruptLines;

    public JsonFileIngestLedger(Path ledgerFile) throws IOException {
        this.ledgerFile = ledgerFile;
        loadExisting();
    }

    public int skippedCorruptLines() {
        return skippedCorruptLines;
    }

    @Override
    public Optional<IngestLedgerEntry> find(String sourceRelativePath) {
        lock.lock();
        try {
            return Optional.ofNullable(latestBySourcePath.get(sourceRelativePath));
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void record(IngestLedgerEntry entry) {
        ObjectNode obj = CoreJson.objectNode()
                .put("sourceRelativePath", entry.sourceRelativePath())
                .put("targetDavPath", entry.targetDavPath())
                .put("sourceId", entry.sourceId())
                .put("sha256", entry.sha256())
                .put("byteSize", entry.byteSize())
                .put("status", entry.status().name())
                .put("ecmObjectId", entry.ecmObjectId())
                .put("errorReason", entry.errorReason())
                .put("updatedAt", entry.updatedAt().toString());
        lock.lock();
        try {
            latestBySourcePath.put(entry.sourceRelativePath(), entry);
            if (ledgerFile.getParent() != null) {
                Files.createDirectories(ledgerFile.getParent());
            }
            Files.writeString(
                    ledgerFile,
                    CoreJson.encode(obj) + "\n",
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );
        } catch (IOException e) {
            throw new IllegalStateException("Failed appending to ingest ledger " + ledgerFile, e);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public List<IngestLedgerEntry> allEntries() {
        lock.lock();
        try {
            return new ArrayList<>(latestBySourcePath.values());
        } finally {
            lock.unlock();
        }
    }

    private void loadExisting() throws IOException {
        if (!Files.isRegularFile(ledgerFile)) {
            return;
        }
        int lineNum = 0;
        try (BufferedReader reader = Files.newBufferedReader(ledgerFile, StandardCharsets.UTF_8)) {
            String line;
            while ((line = reader.readLine()) != null) {
                lineNum++;
                String trimmed = line.trim();
                if (trimmed.isEmpty()) {
                    continue;
                }
                try {
                    ObjectNode obj = CoreJson.parseObject(trimmed);
                    String relPath = CoreJson.getString(obj, "sourceRelativePath");
                    String statusRaw = CoreJson.getString(obj, "status");
                    String updatedRaw = CoreJson.getString(obj, "updatedAt");
                    if (relPath == null || statusRaw == null || updatedRaw == null) {
                        throw new IllegalArgumentException("Missing required ledger fields");
                    }
                    IngestLedgerEntry entry = new IngestLedgerEntry(
                            relPath,
                            CoreJson.getString(obj, "targetDavPath", ""),
                            CoreJson.getString(obj, "sourceId", ""),
                            CoreJson.getString(obj, "sha256", ""),
                            CoreJson.getLong(obj, "byteSize", 0L),
                            IngestStatus.valueOf(statusRaw),
                            CoreJson.getString(obj, "ecmObjectId", ""),
                            CoreJson.getString(obj, "errorReason", ""),
                            Instant.parse(updatedRaw)
                    );
                    latestBySourcePath.put(entry.sourceRelativePath(), entry);
                } catch (Exception corrupt) {
                    skippedCorruptLines++;
                    LOG.warn("Skipping truncated/corrupt ingest ledger line {} in {}: {}",
                            lineNum, ledgerFile.getFileName(), corrupt.getMessage());
                }
            }
        }
    }
}
