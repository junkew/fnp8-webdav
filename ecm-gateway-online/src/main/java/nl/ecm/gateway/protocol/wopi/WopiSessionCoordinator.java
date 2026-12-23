package nl.ecm.gateway.protocol.wopi;

import java.io.InputStream;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.vertx.core.json.JsonArray;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;
import nl.ecm.gateway.observability.GatewayWireTapFilter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Coordinates WOPI locks (bridged to the shared {@link LockManager}) and 5-minute Reservation-throttled
 * Minor version checkpoints across any ECM backend.
 *
 * <p>Uses per-path {@link ReentrantLock} striping (never pinning Java 21 virtual-thread carriers and
 * never serializing unrelated documents) and automatically persists WOPI edit-session state to
 * PostgreSQL ({@code ecm_wopi_sessions}) in multi-pod OpenShift deployments so {@code UNLOCK} on Pod B
 * always finalizes Reservations created on Pod A.
 */
@ApplicationScoped
public class WopiSessionCoordinator {

    public static final String WOPI_TOKEN_PREFIX = "wopi:";
    private static final Logger LOG = LoggerFactory.getLogger(WopiSessionCoordinator.class);
    private static final Logger AUDIT_LOG = LoggerFactory.getLogger(GatewayWireTapFilter.WIRE_LOGGER_NAME);
    private static final int LOCK_STRIPES = 64;
    private static final int MAX_LOCAL_SESSIONS = 4096;

    @Inject
    LockManager lockManager;

    @Inject
    WopiConfig wopiConfig;

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    PostgresDataSourceProvider postgresProvider;

    private final ReentrantLock[] pathLocks = createStripes();
    private final Cache<DavPath, EditSession> localSessions = Caffeine.newBuilder()
            .maximumSize(MAX_LOCAL_SESSIONS)
            .expireAfterWrite(Duration.ofHours(2))
            .build();
    private volatile Long checkpointIntervalOverrideSeconds;

    private static ReentrantLock[] createStripes() {
        ReentrantLock[] stripes = new ReentrantLock[LOCK_STRIPES];
        for (int i = 0; i < LOCK_STRIPES; i++) {
            stripes[i] = new ReentrantLock();
        }
        return stripes;
    }

    private ReentrantLock lockFor(DavPath path) {
        int idx = Math.floorMod(path == null ? 0 : path.value().hashCode(), LOCK_STRIPES);
        return pathLocks[idx];
    }

    public void setCheckpointIntervalOverrideSeconds(Long seconds) {
        this.checkpointIntervalOverrideSeconds = seconds;
    }

    public void clearSessions() {
        localSessions.invalidateAll();
    }

    public Optional<LockStatus> inspectLock(DavPath path) {
        return lockManager.findActiveExclusiveLock(path).map(lock -> {
            boolean isWopi = lock.token().startsWith(WOPI_TOKEN_PREFIX);
            String wopiId = isWopi ? lock.token().substring(WOPI_TOKEN_PREFIX.length()) : "webdav:" + lock.owner();
            EditSession session = loadSession(path);
            Set<String> contributors = session != null ? Set.copyOf(session.contributors) : Set.of(lock.owner());
            return new LockStatus(isWopi ? LockOrigin.WOPI : LockOrigin.WEBDAV, wopiId, lock.owner(), contributors);
        });
    }

    public LockOpResult lock(DavPath path, String wopiLockId, GatewayPrincipal user) {
        if (wopiLockId == null || wopiLockId.isBlank()) {
            return LockOpResult.badRequest("Missing X-WOPI-Lock header");
        }
        ReentrantLock stripe = lockFor(path);
        stripe.lock();
        try {
            Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
            String expectedToken = WOPI_TOKEN_PREFIX + wopiLockId;

            if (existing.isPresent()) {
                DavLock active = existing.get();
                if (expectedToken.equals(active.token())) {
                    lockManager.refresh(path, expectedToken, wopiConfig.lockTimeoutSeconds());
                    EditSession session = loadSession(path);
                    if (session == null) {
                        session = new EditSession(wopiLockId);
                    }
                    session.contributors.add(user.userId());
                    saveSession(path, session);
                    return LockOpResult.ok(wopiLockId);
                }
                return LockOpResult.conflict(externalLockValue(active));
            }

            lockManager.acquireWithToken(
                    path, expectedToken, "exclusive", "0", user.displayName(), wopiConfig.lockTimeoutSeconds(), user.userId()
            );
            EditSession session = new EditSession(wopiLockId);
            session.contributors.add(user.userId());
            saveSession(path, session);
            return LockOpResult.ok(wopiLockId);
        } finally {
            stripe.unlock();
        }
    }

    public LockOpResult unlockAndRelock(DavPath path, String newLockId, String oldLockId, GatewayPrincipal user) {
        if (newLockId == null || newLockId.isBlank() || oldLockId == null || oldLockId.isBlank()) {
            return LockOpResult.badRequest("UNLOCK_AND_RELOCK requires X-WOPI-Lock and X-WOPI-OldLock");
        }
        ReentrantLock stripe = lockFor(path);
        stripe.lock();
        try {
            Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
            if (existing.isEmpty()) {
                return LockOpResult.conflict("");
            }
            DavLock active = existing.get();
            String expectedOldToken = WOPI_TOKEN_PREFIX + oldLockId;
            if (!expectedOldToken.equals(active.token())) {
                return LockOpResult.conflict(externalLockValue(active));
            }

            try {
                lockManager.relock(
                        path, expectedOldToken, WOPI_TOKEN_PREFIX + newLockId,
                        user.displayName(), wopiConfig.lockTimeoutSeconds(), user.userId()
                );
            } catch (DavException conflict) {
                Optional<DavLock> current = lockManager.findActiveExclusiveLock(path);
                return LockOpResult.conflict(current.map(WopiSessionCoordinator::externalLockValue).orElse(""));
            }

            EditSession prev = loadSession(path);
            EditSession next = prev != null ? prev.withLockId(newLockId) : new EditSession(newLockId);
            next.contributors.add(user.userId());
            saveSession(path, next);
            return LockOpResult.ok(newLockId);
        } finally {
            stripe.unlock();
        }
    }

    public LockOpResult getLock(DavPath path) {
        Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
        return existing.map(lock -> LockOpResult.ok(externalLockValue(lock))).orElseGet(() -> LockOpResult.ok(""));
    }

    public LockOpResult refreshLock(DavPath path, String wopiLockId, GatewayPrincipal user) {
        if (wopiLockId == null || wopiLockId.isBlank()) {
            return LockOpResult.badRequest("Missing X-WOPI-Lock header");
        }
        ReentrantLock stripe = lockFor(path);
        stripe.lock();
        try {
            Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
            if (existing.isEmpty()) {
                return LockOpResult.conflict("");
            }
            DavLock active = existing.get();
            String expectedToken = WOPI_TOKEN_PREFIX + wopiLockId;
            if (!expectedToken.equals(active.token())) {
                return LockOpResult.conflict(externalLockValue(active));
            }
            lockManager.refresh(path, expectedToken, wopiConfig.lockTimeoutSeconds());
            EditSession session = loadSession(path);
            if (session != null) {
                session.contributors.add(user.userId());
                saveSession(path, session);
            }
            return LockOpResult.ok(wopiLockId);
        } finally {
            stripe.unlock();
        }
    }

    public UnlockResult unlock(
            DavPath path,
            String wopiLockId,
            GatewayPrincipal user,
            FilteringDavRepository repo
    ) {
        if (wopiLockId == null || wopiLockId.isBlank()) {
            return UnlockResult.badRequest("Missing X-WOPI-Lock header");
        }
        ReentrantLock stripe = lockFor(path);
        stripe.lock();
        try {
            Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
            if (existing.isEmpty()) {
                return UnlockResult.conflict("");
            }
            DavLock active = existing.get();
            String expectedToken = WOPI_TOKEN_PREFIX + wopiLockId;
            if (!expectedToken.equals(active.token())) {
                return UnlockResult.conflict(externalLockValue(active));
            }

            Optional<DavLock> unlocked = lockManager.unlock(path, expectedToken);
            if (unlocked.isEmpty()) {
                return UnlockResult.conflict("");
            }
            EditSession session = removeSession(path);
            DavDocument finalized = null;

            if (session != null && repo.supportsVersioning()) {
                boolean major = gatewayConfig.versioning().checkinAsMajorVersion();
                if (session.reservationDirty) {
                    finalized = repo.checkin(user, path, major);
                } else if (session.anyMinorCommitted && major) {
                    finalized = repo.promoteVersion(user, path);
                }
                if (session.saveCount > 0) {
                    AUDIT_LOG.info("WOPI SESSION CLOSED path={} saves={} contributors={} finalVersion={}",
                            path, session.saveCount, session.contributors,
                            finalized != null ? finalized.versionLabel() : "unchanged");
                }
            }
            return UnlockResult.ok(finalized);
        } finally {
            stripe.unlock();
        }
    }

    public PutResult putFile(
            DavPath path,
            String wopiLockId,
            GatewayPrincipal user,
            FilteringDavRepository repo,
            InputStream content,
            long contentLength,
            String contentType,
            long existingSize
    ) {
        ReentrantLock stripe = lockFor(path);
        stripe.lock();
        try {
            Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
            if (existing.isPresent()) {
                DavLock active = existing.get();
                String expectedToken = wopiLockId != null ? WOPI_TOKEN_PREFIX + wopiLockId : "";
                if (!expectedToken.equals(active.token())) {
                    return PutResult.conflict(externalLockValue(active));
                }
            } else if (existingSize > 0) {
                return PutResult.conflict("");
            }

            EditSession session = loadSession(path);
            if (session == null) {
                session = new EditSession(wopiLockId == null ? "" : wopiLockId);
            }
            session.contributors.add(user.userId());
            session.saveCount++;

            Instant now = Instant.now();
            long intervalSeconds = effectiveCheckpointIntervalSeconds();
            DavDocument saved;

            if (repo.supportsVersioning()) {
                if (intervalSeconds <= 0) {
                    repo.updateReservationContent(user, path, content, contentLength, contentType);
                    saved = repo.checkin(user, path, false);
                    session.reservationDirty = false;
                    session.anyMinorCommitted = true;
                    session.lastCheckpointAt = now;
                } else {
                    saved = repo.updateReservationContent(user, path, content, contentLength, contentType);
                    if (session.lastCheckpointAt != null
                            && Duration.between(session.lastCheckpointAt, now).getSeconds() >= intervalSeconds) {
                        saved = repo.checkin(user, path, false);
                        session.reservationDirty = false;
                        session.anyMinorCommitted = true;
                        session.lastCheckpointAt = now;
                    } else {
                        session.reservationDirty = true;
                        if (session.lastCheckpointAt == null) {
                            session.lastCheckpointAt = now;
                        }
                    }
                }
            } else {
                saved = repo.putDocument(user, path, content, contentLength, contentType, null);
            }

            saveSession(path, session);

            if (existing.isPresent()) {
                lockManager.markModified(path, Set.of(existing.get().token()));
            }
            return PutResult.ok(saved, Set.copyOf(session.contributors));
        } finally {
            stripe.unlock();
        }
    }

    private boolean isClusteredPostgres() {
        return postgresProvider != null && postgresProvider.isPostgresStateActive();
    }

    private EditSession loadSession(DavPath path) {
        if (isClusteredPostgres()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         SELECT wopi_lock_id, reservation_dirty, any_minor_committed,
                                last_checkpoint_at, save_count, contributors_json
                         FROM ecm_wopi_sessions
                         WHERE node_path = ? AND expires_at > NOW()
                         """)) {
                ps.setString(1, path.value());
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        EditSession s = new EditSession(rs.getString(1));
                        s.reservationDirty = rs.getBoolean(2);
                        s.anyMinorCommitted = rs.getBoolean(3);
                        Timestamp ts = rs.getTimestamp(4);
                        s.lastCheckpointAt = ts != null ? ts.toInstant() : null;
                        s.saveCount = rs.getInt(5);
                        String contribJson = rs.getString(6);
                        if (contribJson != null && !contribJson.isBlank()) {
                            JsonArray arr = new JsonArray(contribJson);
                            for (int i = 0; i < arr.size(); i++) {
                                String c = arr.getString(i);
                                if (c != null && !c.isBlank()) {
                                    s.contributors.add(c);
                                }
                            }
                        }
                        return s;
                    }
                    return null;
                }
            } catch (Exception e) {
                LOG.warn("Failed loading cluster WOPI session for {} from PostgreSQL: {}", path, e.getMessage());
            }
        }
        return localSessions.getIfPresent(path);
    }

    private void saveSession(DavPath path, EditSession session) {
        if (isClusteredPostgres()) {
            JsonArray arr = new JsonArray();
            synchronized (session.contributors) {
                session.contributors.forEach(arr::add);
            }
            long ttlSec = Math.max(300L, (wopiConfig != null ? wopiConfig.lockTimeoutSeconds() : 1800L) * 2L);
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         INSERT INTO ecm_wopi_sessions
                             (node_path, wopi_lock_id, reservation_dirty, any_minor_committed,
                              last_checkpoint_at, save_count, contributors_json, updated_at, expires_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), NOW() + (? * INTERVAL '1 second'))
                         ON CONFLICT (node_path) DO UPDATE
                         SET wopi_lock_id = EXCLUDED.wopi_lock_id,
                             reservation_dirty = EXCLUDED.reservation_dirty,
                             any_minor_committed = EXCLUDED.any_minor_committed,
                             last_checkpoint_at = EXCLUDED.last_checkpoint_at,
                             save_count = EXCLUDED.save_count,
                             contributors_json = EXCLUDED.contributors_json,
                             updated_at = NOW(),
                             expires_at = EXCLUDED.expires_at
                         """)) {
                ps.setString(1, path.value());
                ps.setString(2, session.wopiLockId == null ? "" : session.wopiLockId);
                ps.setBoolean(3, session.reservationDirty);
                ps.setBoolean(4, session.anyMinorCommitted);
                if (session.lastCheckpointAt != null) {
                    ps.setTimestamp(5, Timestamp.from(session.lastCheckpointAt));
                } else {
                    ps.setTimestamp(5, null);
                }
                ps.setInt(6, session.saveCount);
                ps.setString(7, arr.encode());
                ps.setLong(8, ttlSec);
                ps.executeUpdate();
                return;
            } catch (Exception e) {
                LOG.warn("Failed saving cluster WOPI session for {} to PostgreSQL: {}", path, e.getMessage());
            }
        }
        localSessions.put(path, session);
    }

    private EditSession removeSession(DavPath path) {
        if (isClusteredPostgres()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         DELETE FROM ecm_wopi_sessions
                         WHERE node_path = ?
                         RETURNING wopi_lock_id, reservation_dirty, any_minor_committed,
                                   last_checkpoint_at, save_count, contributors_json
                         """)) {
                ps.setString(1, path.value());
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        EditSession s = new EditSession(rs.getString(1));
                        s.reservationDirty = rs.getBoolean(2);
                        s.anyMinorCommitted = rs.getBoolean(3);
                        Timestamp ts = rs.getTimestamp(4);
                        s.lastCheckpointAt = ts != null ? ts.toInstant() : null;
                        s.saveCount = rs.getInt(5);
                        String contribJson = rs.getString(6);
                        if (contribJson != null && !contribJson.isBlank()) {
                            JsonArray arr = new JsonArray(contribJson);
                            for (int i = 0; i < arr.size(); i++) {
                                String c = arr.getString(i);
                                if (c != null && !c.isBlank()) {
                                    s.contributors.add(c);
                                }
                            }
                        }
                        return s;
                    }
                    return null;
                }
            } catch (Exception e) {
                LOG.warn("Failed deleting cluster WOPI session for {} from PostgreSQL: {}", path, e.getMessage());
            }
        }
        EditSession existing = localSessions.getIfPresent(path);
        localSessions.invalidate(path);
        return existing;
    }

    private long effectiveCheckpointIntervalSeconds() {
        Long override = checkpointIntervalOverrideSeconds;
        return override != null ? override : wopiConfig.minorCheckpointIntervalSeconds();
    }

    private static String externalLockValue(DavLock lock) {
        return lock.token().startsWith(WOPI_TOKEN_PREFIX)
                ? lock.token().substring(WOPI_TOKEN_PREFIX.length())
                : "webdav:" + lock.owner();
    }

    private static final class EditSession {
        String wopiLockId;
        Instant lastCheckpointAt;
        boolean reservationDirty;
        boolean anyMinorCommitted;
        int saveCount;
        final Set<String> contributors = Collections.synchronizedSet(new LinkedHashSet<>());

        EditSession(String wopiLockId) {
            this.wopiLockId = wopiLockId;
        }

        EditSession withLockId(String newLockId) {
            this.wopiLockId = newLockId;
            return this;
        }
    }

    public enum LockOrigin {
        WOPI, WEBDAV
    }

    public record LockStatus(LockOrigin origin, String lockValue, String owner, Set<String> contributors) {
    }

    public record LockOpResult(int statusCode, String lockHeader, String errorMessage) {
        static LockOpResult ok(String lockHeader) {
            return new LockOpResult(200, lockHeader, null);
        }

        static LockOpResult conflict(String currentLock) {
            return new LockOpResult(409, currentLock, "Lock mismatch");
        }

        static LockOpResult badRequest(String msg) {
            return new LockOpResult(400, null, msg);
        }
    }

    public record UnlockResult(int statusCode, String lockHeader, DavDocument finalizedDoc, String errorMessage) {
        static UnlockResult ok(DavDocument finalizedDoc) {
            return new UnlockResult(200, null, finalizedDoc, null);
        }

        static UnlockResult conflict(String currentLock) {
            return new UnlockResult(409, currentLock, null, "Lock mismatch");
        }

        static UnlockResult badRequest(String msg) {
            return new UnlockResult(400, null, null, msg);
        }
    }

    public record PutResult(int statusCode, String lockHeader, DavDocument document, Set<String> contributors, String errorMessage) {
        static PutResult ok(DavDocument doc, Set<String> contributors) {
            return new PutResult(200, null, doc, contributors, null);
        }

        static PutResult conflict(String currentLock) {
            return new PutResult(409, currentLock, null, Set.of(), "Lock mismatch or missing lock");
        }
    }
}
