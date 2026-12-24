package nl.ecm.gateway.core.lock;

import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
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
 * <p>Uses PostgreSQL server-side {@code NOW()} timestamps (eliminating pod clock skew), targeted
 * ancestor/descendant lock queries instead of full-table scans, atomic {@code RETURNING} updates/deletes
 * for {@link #refresh}, {@link #unlock}, and {@link #relock}, and per-subtree advisory locking.
 */
@ApplicationScoped
@Typed(PostgresLockManager.class)
public class PostgresLockManager implements LockManager {

    private static final long MIN_TIMEOUT_SECONDS = 1L;
    private static final long MAX_TIMEOUT_SECONDS = 86_400L;
    private static final long ROOT_ADVISORY_KEY = 71029384712L;

    @Inject
    PostgresDataSourceProvider dataSourceProvider;

    private static long clampTimeout(long timeoutSeconds) {
        return Math.max(MIN_TIMEOUT_SECONDS, Math.min(timeoutSeconds, MAX_TIMEOUT_SECONDS));
    }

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
        long safeTimeout = clampTimeout(timeoutSeconds);
        boolean infinity = "infinity".equalsIgnoreCase(depth);
        try (Connection conn = dataSourceProvider.getConnection()) {
            boolean prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                acquireSubtreeGuard(conn, path, infinity);
                pruneExpiredForTargets(conn, path);

                Optional<DavLock> existingByToken = findByToken(conn, explicitToken);
                if (existingByToken.isPresent()) {
                    DavLock existing = existingByToken.get();
                    if (!existing.covers(path)) {
                        conn.rollback();
                        throw DavException.conflict("Lock token is already active on another resource: " + existing.path());
                    }
                    String effOwner = owner != null && !owner.isBlank() ? owner : existing.owner();
                    DavLock refreshed = updateLockExpiry(conn, explicitToken, effOwner, safeTimeout);
                    conn.commit();
                    return refreshed;
                }

                List<DavLock> conflicting = loadOverlappingLocks(conn, path, infinity);
                for (DavLock existing : conflicting) {
                    boolean overlaps = existing.covers(path) || (infinity && path.isAncestorOf(existing.path()));
                    if (overlaps && ("exclusive".equalsIgnoreCase(existing.scope()) || "exclusive".equalsIgnoreCase(scope))) {
                        conn.rollback();
                        throw DavException.locked("Resource is already exclusively locked: " + existing.path());
                    }
                }

                DavLock inserted;
                try (PreparedStatement ps = conn.prepareStatement("""
                        INSERT INTO ecm_webdav_locks
                        (lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                         timeout_seconds, expires_at, created_by, modified)
                        VALUES (?, ?, ?, 'write', ?, ?, ?, NOW() + (? * INTERVAL '1 second'), ?, FALSE)
                        RETURNING lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                                  timeout_seconds, expires_at, created_by, modified
                        """)) {
                    ps.setString(1, explicitToken);
                    ps.setString(2, path.value());
                    ps.setString(3, scope);
                    ps.setString(4, depth);
                    ps.setString(5, owner);
                    ps.setLong(6, safeTimeout);
                    ps.setLong(7, safeTimeout);
                    ps.setString(8, actor);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (!rs.next()) {
                            throw new SQLException("INSERT INTO ecm_webdav_locks returned no row");
                        }
                        inserted = mapRow(rs);
                    }
                }
                conn.commit();
                return inserted;
            } catch (DavException de) {
                rollbackQuietly(conn);
                throw de;
            } catch (Exception e) {
                rollbackQuietly(conn);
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
        long safeTimeout = clampTimeout(timeoutSeconds);
        try (Connection conn = dataSourceProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement("""
                     UPDATE ecm_webdav_locks
                     SET timeout_seconds = ?,
                         expires_at = NOW() + (? * INTERVAL '1 second')
                     WHERE lock_token = ?
                       AND expires_at > NOW()
                     RETURNING lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                               timeout_seconds, expires_at, created_by, modified
                     """)) {
            ps.setLong(1, safeTimeout);
            ps.setLong(2, safeTimeout);
            ps.setString(3, token);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw DavException.preconditionFailed("Lock token not found or expired: " + token, "lock-token-matches-request-uri");
                }
                DavLock refreshed = mapRow(rs);
                if (!refreshed.covers(path)) {
                    throw DavException.preconditionFailed("Lock token does not cover path: " + path, "lock-token-matches-request-uri");
                }
                return refreshed;
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed refreshing cluster WebDAV lock in PostgreSQL", e);
        }
    }

    @Override
    public DavLock relock(
            DavPath path,
            String oldToken,
            String newToken,
            String owner,
            long timeoutSeconds,
            String actor
    ) {
        long safeTimeout = clampTimeout(timeoutSeconds);
        try (Connection conn = dataSourceProvider.getConnection()) {
            boolean prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                acquireSubtreeGuard(conn, path, false);
                Optional<DavLock> existingOpt = findByToken(conn, oldToken);
                if (existingOpt.isEmpty() || !existingOpt.get().covers(path)) {
                    conn.rollback();
                    throw DavException.conflict("Active lock does not match expected old token");
                }
                DavLock existing = existingOpt.get();
                if (!oldToken.equals(newToken) && findByToken(conn, newToken).isPresent()) {
                    conn.rollback();
                    throw DavException.conflict("New lock token is already active on another resource");
                }
                String effOwner = owner != null && !owner.isBlank() ? owner : existing.owner();
                String effActor = actor != null && !actor.isBlank() ? actor : existing.createdBy();
                DavLock updated;
                try (PreparedStatement ps = conn.prepareStatement("""
                        UPDATE ecm_webdav_locks
                        SET lock_token = ?,
                            lock_owner = ?,
                            timeout_seconds = ?,
                            expires_at = NOW() + (? * INTERVAL '1 second'),
                            created_by = ?
                        WHERE lock_token = ?
                          AND expires_at > NOW()
                        RETURNING lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                                  timeout_seconds, expires_at, created_by, modified
                        """)) {
                    ps.setString(1, newToken);
                    ps.setString(2, effOwner);
                    ps.setLong(3, safeTimeout);
                    ps.setLong(4, safeTimeout);
                    ps.setString(5, effActor);
                    ps.setString(6, oldToken);
                    try (ResultSet rs = ps.executeQuery()) {
                        if (!rs.next()) {
                            conn.rollback();
                            throw DavException.conflict("Lock expired concurrently during relock");
                        }
                        updated = mapRow(rs);
                    }
                }
                conn.commit();
                return updated;
            } catch (DavException de) {
                rollbackQuietly(conn);
                throw de;
            } catch (Exception e) {
                rollbackQuietly(conn);
                throw new IllegalStateException("Failed atomically relocking in PostgreSQL", e);
            } finally {
                conn.setAutoCommit(prevAuto);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed connecting to PostgreSQL for atomic relock", e);
        }
    }

    @Override
    public Optional<DavLock> unlock(DavPath path, String token) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            String[] ancestors = ancestorPaths(path);
            Array pathArray = conn.createArrayOf("text", ancestors);
            try (PreparedStatement ps = conn.prepareStatement("""
                    DELETE FROM ecm_webdav_locks
                    WHERE lock_token = ?
                      AND expires_at > NOW()
                      AND (node_path = ? OR (LOWER(lock_depth) = 'infinity' AND node_path = ANY(?)))
                    RETURNING lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                              timeout_seconds, expires_at, created_by, modified
                    """)) {
                ps.setString(1, token);
                ps.setString(2, path.value());
                ps.setArray(3, pathArray);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(mapRow(rs));
                    }
                    return Optional.empty();
                }
            } finally {
                pathArray.free();
            }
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
    public void assertSubtreeUnlockedOrTokenValid(DavPath rootPath, Set<String> submittedTokens) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            for (DavLock lock : loadOverlappingLocks(conn, rootPath, true)) {
                if ("exclusive".equalsIgnoreCase(lock.scope())
                        && (lock.covers(rootPath) || (rootPath != null && rootPath.isAncestorOf(lock.path())))) {
                    if (submittedTokens == null || !submittedTokens.contains(lock.token())) {
                        throw DavException.locked("Resource or descendant is locked by " + lock.owner() + " (" + lock.path() + ")");
                    }
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed checking subtree locks in PostgreSQL", e);
        }
    }

    @Override
    public void markModified(DavPath path, Set<String> submittedTokens) {
        try (Connection conn = dataSourceProvider.getConnection()) {
            for (DavLock lock : loadCandidateLocks(conn, path)) {
                if (lock.covers(path)
                        && (submittedTokens == null || submittedTokens.isEmpty() || submittedTokens.contains(lock.token()))) {
                    try (PreparedStatement ps = conn.prepareStatement(
                            "UPDATE ecm_webdav_locks SET modified = TRUE WHERE lock_token = ? AND expires_at > NOW()")) {
                        ps.setString(1, lock.token());
                        ps.executeUpdate();
                    }
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed marking cluster WebDAV lock modified in PostgreSQL", e);
        }
    }

    private static void acquireSubtreeGuard(Connection conn, DavPath path, boolean infinity) throws SQLException {
        long key = (infinity || path.isRoot())
                ? ROOT_ADVISORY_KEY
                : (ROOT_ADVISORY_KEY ^ topSegment(path).hashCode());
        try (PreparedStatement ps = conn.prepareStatement("SELECT pg_advisory_xact_lock(?)")) {
            ps.setLong(1, key);
            ps.execute();
        }
        if (key != ROOT_ADVISORY_KEY) {
            // Also take shared root lock so root infinity locks serialize cleanly without blocking sibling subtrees
            try (PreparedStatement ps = conn.prepareStatement("SELECT pg_advisory_xact_lock_shared(?)")) {
                ps.setLong(1, ROOT_ADVISORY_KEY);
                ps.execute();
            }
        }
    }

    private static String topSegment(DavPath path) {
        String v = path.value();
        int slash = v.indexOf('/', 1);
        return slash > 0 ? v.substring(0, slash) : v;
    }

    private static void pruneExpiredForTargets(Connection conn, DavPath path) throws SQLException {
        String[] ancestors = ancestorPaths(path);
        Array arr = conn.createArrayOf("text", ancestors);
        try (PreparedStatement ps = conn.prepareStatement(
                "DELETE FROM ecm_webdav_locks WHERE expires_at <= NOW() AND node_path = ANY(?)")) {
            ps.setArray(1, arr);
            ps.executeUpdate();
        } finally {
            arr.free();
        }
    }

    private static DavLock updateLockExpiry(
            Connection conn,
            String token,
            String owner,
            long safeTimeout
    ) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("""
                UPDATE ecm_webdav_locks
                SET lock_owner = ?,
                    timeout_seconds = ?,
                    expires_at = NOW() + (? * INTERVAL '1 second')
                WHERE lock_token = ?
                RETURNING lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                          timeout_seconds, expires_at, created_by, modified
                """)) {
            ps.setString(1, owner);
            ps.setLong(2, safeTimeout);
            ps.setLong(3, safeTimeout);
            ps.setString(4, token);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new SQLException("Lock vanished during refresh");
                }
                return mapRow(rs);
            }
        }
    }

    private static Optional<DavLock> findByToken(Connection conn, String token) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("""
                SELECT lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                       timeout_seconds, expires_at, created_by, modified
                FROM ecm_webdav_locks
                WHERE lock_token = ? AND expires_at > NOW()
                """)) {
            ps.setString(1, token);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(mapRow(rs));
                }
            }
        }
        return Optional.empty();
    }

    private static List<DavLock> loadOverlappingLocks(Connection conn, DavPath path, boolean infinity) throws SQLException {
        List<DavLock> out = loadCandidateLocks(conn, path);
        if (!infinity) {
            return out;
        }
        String prefix = path.isRoot() ? "/%" : escapeLike(path.value()) + "/%";
        try (PreparedStatement ps = conn.prepareStatement("""
                SELECT lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                       timeout_seconds, expires_at, created_by, modified
                FROM ecm_webdav_locks
                WHERE expires_at > NOW() AND node_path LIKE ? ESCAPE '\\'
                """)) {
            ps.setString(1, prefix);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(mapRow(rs));
                }
            }
        }
        return out;
    }

    private static List<DavLock> loadCandidateLocks(Connection conn, DavPath path) throws SQLException {
        List<DavLock> out = new ArrayList<>();
        String[] ancestors = ancestorPaths(path);
        Array pathArray = conn.createArrayOf("text", ancestors);
        try (PreparedStatement ps = conn.prepareStatement("""
                SELECT lock_token, node_path, lock_scope, lock_type, lock_depth, lock_owner,
                       timeout_seconds, expires_at, created_by, modified
                FROM ecm_webdav_locks
                WHERE expires_at > NOW()
                  AND (node_path = ? OR (LOWER(lock_depth) = 'infinity' AND node_path = ANY(?)))
                """)) {
            ps.setString(1, path.value());
            ps.setArray(2, pathArray);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(mapRow(rs));
                }
            }
        } finally {
            pathArray.free();
        }
        return out;
    }

    private static String[] ancestorPaths(DavPath path) {
        List<String> list = new ArrayList<>();
        DavPath cursor = path == null ? DavPath.ROOT : path;
        int guard = 0;
        while (cursor != null && guard++ < 64) {
            list.add(cursor.value());
            if (cursor.isRoot()) {
                break;
            }
            cursor = cursor.parent();
        }
        return list.toArray(String[]::new);
    }

    private static String escapeLike(String raw) {
        return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }

    private static void rollbackQuietly(Connection conn) {
        try {
            conn.rollback();
        } catch (SQLException ignored) {
        }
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
