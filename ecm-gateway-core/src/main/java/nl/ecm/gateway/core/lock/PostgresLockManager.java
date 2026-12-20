package nl.ecm.gateway.core.lock;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Typed;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;

/**
 * Cluster-safe PostgreSQL {@link LockManager} for multi-pod OpenShift deployments.
 *
 * <p>Uses pooled connections from {@link PostgresDataSourceProvider} and serializes conflicting
 * lock acquisitions across pods via a PostgreSQL transaction-scoped advisory lock
 * ({@code pg_advisory_xact_lock}) so a WebDAV/WOPI {@code LOCK} acquired on Pod A is immediately
 * enforced on Pod B.
 */
@ApplicationScoped
@Typed(PostgresLockManager.class)
public class PostgresLockManager implements LockManager {

    private static final long ADVISORY_LOCK_KEY = 71029384712L;

    @Inject
    PostgresDataSourceProvider dataSourceProvider;

    @Override
    public DavLock acquire(
            DavPath path,
            String scope,
            String depth,
            String owner,
            long timeoutSeconds,
            String actor
    ) {
        String token = "opaquelocktoken:" + UUID.randomUUID();
        return acquireWithToken(path, token, scope, depth, owner, timeoutSeconds, actor);
    }

    @Override
    public DavLock acquireWithToken(
            DavPath path,
            String explicitToken,
            String scope,
            String depth,
            String owner,
            long timeoutSeconds,
            String actor
    ) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            boolean prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                acquireClusterMutationGuard(conn);
                pruneExpired(conn);

                List<DavLock> active = loadAllActive(conn);
                for (DavLock existing : active) {
                    if (existing.token().equals(explicitToken) && existing.covers(path)) {
                        Instant newExpiry = Instant.now().plusSeconds(timeoutSeconds);
                        String effOwner = owner != null && !owner.isBlank() ? owner : existing.owner();
                        try (PreparedStatement ps = conn.prepareStatement(
                                "UPDATE ecm_webdav_locks SET lock_owner = ?, timeout_seconds = ?, expires_at = ? "
                                        + "WHERE lock_token = ?")) {
                            ps.setString(1, effOwner);
                            ps.setLong(2, timeoutSeconds);
                            ps.setTimestamp(3, Timestamp.from(newExpiry));
                            ps.setString(4, explicitToken);
                            ps.executeUpdate();
                        }
                        conn.commit();
                        return new DavLock(
                                existing.token(), existing.path(), existing.scope(), existing.type(),
                                existing.depth(), effOwner, timeoutSeconds, newExpiry,
                                existing.createdBy(), existing.modified()
                        );
                    }
                }

                for (DavLock existing : active) {
                    boolean overlaps = existing.covers(path)
                            || ("infinity".equalsIgnoreCase(depth) && path.isAncestorOf(existing.path()));
                    if (overlaps && ("exclusive".equalsIgnoreCase(existing.scope()) || "exclusive".equalsIgnoreCase(scope))) {
                        conn.rollback();
                        throw DavException.locked("Resource is already exclusively locked: " + existing.path());
                    }
                }

                Instant expires = Instant.now().plusSeconds(timeoutSeconds);
                DavLock lock = new DavLock(explicitToken, path, scope, "write", depth, owner, timeoutSeconds, expires, actor, false);
                try (PreparedStatement ps = conn.prepareStatement("""
                        INSERT INTO ecm_webdav_locks
                        (lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                         timeout_seconds, expires_at, created_by, modified)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """)) {
                    ps.setString(1, lock.token());
                    ps.setString(2, lock.path().value());
                    ps.setString(3, lock.scope());
                    ps.setString(4, lock.type());
                    ps.setString(5, lock.depth());
                    ps.setString(6, lock.owner());
                    ps.setLong(7, lock.timeoutSeconds());
                    ps.setTimestamp(8, Timestamp.from(lock.expiresAt()));
                    ps.setString(9, lock.createdBy());
                    ps.setBoolean(10, lock.modified());
                    ps.executeUpdate();
                }
                conn.commit();
                return lock;
            } catch (DavException de) {
                throw de;
            } catch (Exception e) {
                try {
                    conn.rollback();
                } catch (SQLException ignored) {
                }
                throw new IllegalStateException("Failed acquiring cluster WebDAV lock in PostgreSQL", e);
            } finally {
                conn.setAutoCommit(prevAuto);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed connecting to PostgreSQL for lock acquisition", e);
        }
    }

    @Override
    public DavLock refresh(DavPath path, String token, long timeoutSeconds) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            pruneExpired(conn);
            Optional<DavLock> existing = findByToken(conn, token);
            if (existing.isEmpty() || !existing.get().covers(path)) {
                throw DavException.preconditionFailed("Lock token not found or expired: " + token, "lock-token-matches-request-uri");
            }
            Instant newExpiry = Instant.now().plusSeconds(timeoutSeconds);
            try (PreparedStatement ps = conn.prepareStatement(
                    "UPDATE ecm_webdav_locks SET timeout_seconds = ?, expires_at = ? WHERE lock_token = ?")) {
                ps.setLong(1, timeoutSeconds);
                ps.setTimestamp(2, Timestamp.from(newExpiry));
                ps.setString(3, token);
                ps.executeUpdate();
            }
            DavLock prev = existing.get();
            return new DavLock(
                    prev.token(), prev.path(), prev.scope(), prev.type(), prev.depth(),
                    prev.owner(), timeoutSeconds, newExpiry, prev.createdBy(), prev.modified()
            );
        } catch (SQLException e) {
            throw new IllegalStateException("Failed refreshing cluster WebDAV lock in PostgreSQL", e);
        }
    }

    @Override
    public Optional<DavLock> unlock(DavPath path, String token) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            pruneExpired(conn);
            Optional<DavLock> existing = findByToken(conn, token);
            if (existing.isEmpty() || !existing.get().covers(path)) {
                return Optional.empty();
            }
            try (PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_webdav_locks WHERE lock_token = ?")) {
                ps.setString(1, token);
                ps.executeUpdate();
            }
            return existing;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed unlocking cluster WebDAV lock in PostgreSQL", e);
        }
    }

    @Override
    public List<DavLock> activeLocksFor(DavPath path) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            List<DavLock> matched = new ArrayList<>();
            for (DavLock lock : loadCandidateLocks(conn, path)) {
                if (lock.covers(path)) {
                    matched.add(lock);
                }
            }
            return matched;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed querying cluster WebDAV locks from PostgreSQL", e);
        }
    }

    @Override
    public Optional<DavLock> findActiveExclusiveLock(DavPath path) {
        for (DavLock lock : activeLocksFor(path)) {
            if ("exclusive".equalsIgnoreCase(lock.scope())) {
                return Optional.of(lock);
            }
        }
        return Optional.empty();
    }

    @Override
    public void assertUnlockedOrTokenValid(DavPath path, Set<String> submittedTokens) {
        for (DavLock lock : activeLocksFor(path)) {
            if ("exclusive".equalsIgnoreCase(lock.scope())) {
                if (submittedTokens == null || !submittedTokens.contains(lock.token())) {
                    throw DavException.locked("Resource is locked by " + lock.owner() + " (" + lock.path() + ")");
                }
            }
        }
    }

    @Override
    public void markModified(DavPath path, Set<String> submittedTokens) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            for (DavLock lock : loadCandidateLocks(conn, path)) {
                if (lock.covers(path)
                        && (submittedTokens == null || submittedTokens.isEmpty() || submittedTokens.contains(lock.token()))) {
                    try (PreparedStatement ps = conn.prepareStatement(
                            "UPDATE ecm_webdav_locks SET modified = TRUE WHERE lock_token = ?")) {
                        ps.setString(1, lock.token());
                        ps.executeUpdate();
                    }
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed marking cluster WebDAV lock modified in PostgreSQL", e);
        }
    }

    private static void acquireClusterMutationGuard(Connection conn) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            ps.setLong(1, ADVISORY_LOCK_KEY);
            ps.execute();
        }
    }

    private static void pruneExpired(Connection conn) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_webdav_locks WHERE expires_at <= ?")) {
            ps.setTimestamp(1, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        }
    }

    private static Optional<DavLock> findByToken(Connection conn, String token) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner, "
                        + "timeout_seconds, expires_at, created_by, modified "
                        + "FROM ecm_webdav_locks WHERE lock_token = ? AND expires_at > ?")) {
            ps.setString(1, token);
            ps.setTimestamp(2, Timestamp.from(Instant.now()));
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    private static List<DavLock> loadAllActive(Connection conn) throws SQLException {
        List<DavLock> out = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner, "
                        + "timeout_seconds, expires_at, created_by, modified "
                        + "FROM ecm_webdav_locks WHERE expires_at > ?")) {
            ps.setTimestamp(1, Timestamp.from(Instant.now()));
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(mapRow(rs));
                }
            }
        }
        return out;
    }

    private static List<DavLock> loadCandidateLocks(Connection conn, DavPath path) throws SQLException {
        // Match exact path or any ancestor path that may hold an infinity depth lock
        List<DavLock> out = new ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement(
                "SELECT lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner, "
                        + "timeout_seconds, expires_at, created_by, modified "
                        + "FROM ecm_webdav_locks "
                        + "WHERE expires_at > ? AND (node_path = ? OR LOWER(lock_depth) = 'infinity')")) {
            ps.setTimestamp(1, Timestamp.from(Instant.now()));
            ps.setString(2, path.value());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(mapRow(rs));
                }
            }
        }
        return out;
    }

    private static DavLock mapRow(ResultSet rs) throws SQLException {
        return new DavLock(
                rs.getString(1),
                DavPath.of(rs.getString(2)),
                rs.getString(3),
                rs.getString(4),
                rs.getString(5),
                rs.getString(6),
                rs.getLong(7),
                rs.getTimestamp(8).toInstant(),
                rs.getString(9),
                rs.getBoolean(10)
        );
    }
}
