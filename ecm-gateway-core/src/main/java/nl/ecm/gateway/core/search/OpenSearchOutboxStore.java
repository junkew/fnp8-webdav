package nl.ecm.gateway.core.search;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Multi-pod safe PostgreSQL transactional outbox ({@code ecm_search_outbox}) for durable
 * OpenSearch indexing and deletion across restarts or OpenSearch cluster outages.
 *
 * <p>Uses {@code FOR UPDATE SKIP LOCKED} so multiple OpenShift pods can drain batches concurrently
 * without duplicating work, with exponential backoff on transient failures.
 */
@ApplicationScoped
public class OpenSearchOutboxStore {

    private static final Logger LOG = LoggerFactory.getLogger(OpenSearchOutboxStore.class);
    private static final int MAX_ATTEMPTS = 8;

    public record OutboxEntry(
            long outboxId,
            String operation,
            String docId,
            String nodePath,
            String payloadJson,
            int attempts
    ) {
    }

    @Inject
    PostgresDataSourceProvider dataSourceProvider;

    public boolean isPostgresEnabled() {
        return dataSourceProvider != null && dataSourceProvider.isPostgresStateActive();
    }

    public void enqueueUpsert(String docId, DavPath path, JsonObject document) {
        if (!isPostgresEnabled() || docId == null || path == null || document == null) {
            return;
        }
        String sql = """
                INSERT INTO ecm_search_outbox (operation, doc_id, node_path, payload_json, attempts, next_attempt_at)
                VALUES ('INDEX', ?, ?, ?, 0, NOW())
                """;
        try (Connection conn = dataSourceProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, docId);
            ps.setString(2, path.value());
            ps.setString(3, document.encode());
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.warn("Failed enqueuing OpenSearch INDEX outbox entry for {}: {}", path, e.getMessage());
        }
    }

    public void enqueueDelete(DavPath path) {
        if (!isPostgresEnabled() || path == null || path.isRoot()) {
            return;
        }
        String sql = """
                INSERT INTO ecm_search_outbox (operation, doc_id, node_path, payload_json, attempts, next_attempt_at)
                VALUES ('DELETE', NULL, ?, NULL, 0, NOW())
                """;
        try (Connection conn = dataSourceProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, path.value());
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.warn("Failed enqueuing OpenSearch DELETE outbox entry for {}: {}", path, e.getMessage());
        }
    }

    /**
     * Claims up to {@code batchSize} due outbox rows and postpones their {@code next_attempt_at}
     * lease by 60 seconds so sibling pods skip them while this pod flushes to OpenSearch.
     */
    public List<OutboxEntry> claimDueBatch(int batchSize) {
        if (!isPostgresEnabled()) {
            return List.of();
        }
        int cap = Math.max(1, Math.min(batchSize, 200));
        String sql = """
                WITH due AS (
                    SELECT outbox_id
                    FROM ecm_search_outbox
                    WHERE next_attempt_at <= NOW()
                      AND attempts < ?
                    ORDER BY next_attempt_at ASC, outbox_id ASC
                    LIMIT ?
                    FOR UPDATE SKIP LOCKED
                )
                UPDATE ecm_search_outbox o
                SET attempts = o.attempts + 1,
                    next_attempt_at = NOW() + INTERVAL '60 seconds'
                FROM due
                WHERE o.outbox_id = due.outbox_id
                RETURNING o.outbox_id, o.operation, o.doc_id, o.node_path, o.payload_json, o.attempts
                """;
        List<OutboxEntry> entries = new ArrayList<>();
        try (Connection conn = dataSourceProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setInt(1, MAX_ATTEMPTS);
            ps.setInt(2, cap);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    entries.add(new OutboxEntry(
                            rs.getLong(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getString(5),
                            rs.getInt(6)
                    ));
                }
            }
        } catch (SQLException e) {
            LOG.debug("Skipping OpenSearch outbox claim: {}", e.getMessage());
        }
        return entries;
    }

    public void acknowledgeCompleted(List<Long> outboxIds) {
        if (!isPostgresEnabled() || outboxIds == null || outboxIds.isEmpty()) {
            return;
        }
        try (Connection conn = dataSourceProvider.getConnection()) {
            java.sql.Array arr = conn.createArrayOf("bigint", outboxIds.toArray(new Long[0]));
            try (PreparedStatement ps = conn.prepareStatement(
                    "DELETE FROM ecm_search_outbox WHERE outbox_id = ANY(?)")) {
                ps.setArray(1, arr);
                ps.executeUpdate();
            } finally {
                arr.free();
            }
        } catch (SQLException e) {
            LOG.warn("Failed acknowledging {} OpenSearch outbox rows: {}", outboxIds.size(), e.getMessage());
        }
    }

    public void recordFailure(long outboxId, int attempts, String errorMessage) {
        if (!isPostgresEnabled()) {
            return;
        }
        long backoffSeconds = Math.min(900L, 10L * (1L << Math.min(attempts, 6)));
        String truncated = errorMessage == null ? "Unknown error"
                : (errorMessage.length() > 500 ? errorMessage.substring(0, 500) : errorMessage);
        String sql = """
                UPDATE ecm_search_outbox
                SET last_error = ?,
                    next_attempt_at = NOW() + (? * INTERVAL '1 second')
                WHERE outbox_id = ?
                """;
        try (Connection conn = dataSourceProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, truncated);
            ps.setLong(2, backoffSeconds);
            ps.setLong(3, outboxId);
            ps.executeUpdate();
        } catch (SQLException e) {
            LOG.debug("Failed updating OpenSearch outbox backoff for id={}: {}", outboxId, e.getMessage());
        }
    }
}
