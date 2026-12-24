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

import io.vertx.core.json.JsonObject;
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
        JsonObject obj = new JsonObject()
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
                    obj.encode() + "\n",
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
                    JsonObject obj = new JsonObject(trimmed);
                    String relPath = obj.getString("sourceRelativePath");
                    String statusRaw = obj.getString("status");
                    String updatedRaw = obj.getString("updatedAt");
                    if (relPath == null || statusRaw == null || updatedRaw == null) {
                        throw new IllegalArgumentException("Missing required ledger fields");
                    }
                    IngestLedgerEntry entry = new IngestLedgerEntry(
                            relPath,
                            obj.getString("targetDavPath", ""),
                            obj.getString("sourceId", ""),
                            obj.getString("sha256", ""),
                            obj.getLong("byteSize", 0L),
                            IngestStatus.valueOf(statusRaw),
                            obj.getString("ecmObjectId", ""),
                            obj.getString("errorReason", ""),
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
