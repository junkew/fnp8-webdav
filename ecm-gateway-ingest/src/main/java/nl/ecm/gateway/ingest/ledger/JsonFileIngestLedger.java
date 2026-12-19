package nl.ecm.gateway.ingest.ledger;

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

import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.ingest.domain.IngestLedgerEntry;
import nl.ecm.gateway.ingest.domain.IngestStatus;
import nl.ecm.gateway.ingest.port.IngestLedger;

/**
 * Append-only NDJSON (JSON Lines) persistent {@link IngestLedger} supporting crash-safe restarts
 * and idempotent resume without requiring an external database during local PoC runs.
 */
public class JsonFileIngestLedger implements IngestLedger {

    private final Path ledgerFile;
    private final Map<String, IngestLedgerEntry> latestBySourcePath = new LinkedHashMap<>();

    public JsonFileIngestLedger(Path ledgerFile) throws IOException {
        this.ledgerFile = ledgerFile;
        loadExisting();
    }

    @Override
    public synchronized Optional<IngestLedgerEntry> find(String sourceRelativePath) {
        return Optional.ofNullable(latestBySourcePath.get(sourceRelativePath));
    }

    @Override
    public synchronized void record(IngestLedgerEntry entry) {
        latestBySourcePath.put(entry.sourceRelativePath(), entry);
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
        try {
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
        }
    }

    @Override
    public synchronized List<IngestLedgerEntry> allEntries() {
        return new ArrayList<>(latestBySourcePath.values());
    }

    private void loadExisting() throws IOException {
        if (!Files.isRegularFile(ledgerFile)) {
            return;
        }
        for (String line : Files.readAllLines(ledgerFile, StandardCharsets.UTF_8)) {
            String trimmed = line.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            JsonObject obj = new JsonObject(trimmed);
            IngestLedgerEntry entry = new IngestLedgerEntry(
                    obj.getString("sourceRelativePath"),
                    obj.getString("targetDavPath"),
                    obj.getString("sourceId", ""),
                    obj.getString("sha256", ""),
                    obj.getLong("byteSize", 0L),
                    IngestStatus.valueOf(obj.getString("status")),
                    obj.getString("ecmObjectId", ""),
                    obj.getString("errorReason", ""),
                    Instant.parse(obj.getString("updatedAt"))
            );
            latestBySourcePath.put(entry.sourceRelativePath(), entry);
        }
    }
}
