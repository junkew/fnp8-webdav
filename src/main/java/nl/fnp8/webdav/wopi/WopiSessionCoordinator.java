package nl.fnp8.webdav.wopi;

import java.io.InputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.protocol.lock.DavLock;
import nl.fnp8.webdav.protocol.lock.LockManager;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavPath;
import nl.fnp8.webdav.spi.DavPrincipal;
import nl.fnp8.webdav.spi.DavRepository;
import nl.fnp8.webdav.spi.DavVersionRepository;
import org.jboss.logging.Logger;

/**
 * Coordinates WOPI locks (bridged to the shared WebDAV {@link LockManager}) and 5-minute
 * Reservation-throttled Minor version checkpoints in FileNet P8.
 *
 * <p>Cross-protocol lock isolation:
 * <ul>
 *   <li>WOPI locks are stored in {@link LockManager} with prefix {@code wopi:}, automatically blocking
 *       conflicting WebDAV {@code LOCK}/{@code PUT} calls with {@code 423 Locked}.</li>
 *   <li>Active WebDAV locks ({@code opaquelocktoken:...}) automatically cause WOPI {@code LOCK}/{@code PutFile}
 *       calls to return {@code 409 Conflict} with {@code X-WOPI-Lock}.</li>
 * </ul>
 */
@ApplicationScoped
public class WopiSessionCoordinator {

    public static final String WOPI_TOKEN_PREFIX = "wopi:";
    private static final Logger AUDIT_LOG = Logger.getLogger("nl.fnp8.webdav.WIRE");

    @Inject
    LockManager lockManager;

    @Inject
    WopiConfig wopiConfig;

    @Inject
    WebDavConfig webDavConfig;

    private final Map<DavPath, EditSession> sessions = new ConcurrentHashMap<>();

    /**
     * Optional override for tests to control the checkpoint interval without restarting Quarkus.
     */
    private volatile Long checkpointIntervalOverrideSeconds;

    public void setCheckpointIntervalOverrideSeconds(Long seconds) {
        this.checkpointIntervalOverrideSeconds = seconds;
    }

    public void clearSessions() {
        sessions.clear();
    }

    public Optional<LockStatus> inspectLock(DavPath path) {
        return lockManager.findActiveExclusiveLock(path).map(lock -> {
            boolean isWopi = lock.token().startsWith(WOPI_TOKEN_PREFIX);
            String wopiId = isWopi ? lock.token().substring(WOPI_TOKEN_PREFIX.length()) : "webdav:" + lock.owner();
            EditSession session = sessions.get(path);
            Set<String> contributors = session != null
                    ? Set.copyOf(session.contributors)
                    : Set.of(lock.owner());
            return new LockStatus(isWopi ? LockOrigin.WOPI : LockOrigin.WEBDAV, wopiId, lock.owner(), contributors);
        });
    }

    public synchronized LockOpResult lock(DavPath path, String wopiLockId, WopiPrincipal user) {
        if (wopiLockId == null || wopiLockId.isBlank()) {
            return LockOpResult.badRequest("Missing X-WOPI-Lock header");
        }
        Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
        String expectedToken = WOPI_TOKEN_PREFIX + wopiLockId;

        if (existing.isPresent()) {
            DavLock active = existing.get();
            if (expectedToken.equals(active.token())) {
                lockManager.refresh(path, expectedToken, wopiConfig.lockTimeoutSeconds());
                sessions.computeIfAbsent(path, p -> new EditSession(wopiLockId)).contributors.add(user.userId());
                return LockOpResult.ok(wopiLockId);
            }
            return LockOpResult.conflict(externalLockValue(active));
        }

        lockManager.acquireWithToken(
                path,
                expectedToken,
                "exclusive",
                "0",
                user.displayName(),
                wopiConfig.lockTimeoutSeconds(),
                user.userId()
        );
        EditSession session = new EditSession(wopiLockId);
        session.contributors.add(user.userId());
        sessions.put(path, session);
        return LockOpResult.ok(wopiLockId);
    }

    public synchronized LockOpResult unlockAndRelock(DavPath path, String newLockId, String oldLockId, WopiPrincipal user) {
        if (newLockId == null || newLockId.isBlank() || oldLockId == null || oldLockId.isBlank()) {
            return LockOpResult.badRequest("UNLOCK_AND_RELOCK requires X-WOPI-Lock and X-WOPI-OldLock");
        }
        Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
        if (existing.isEmpty()) {
            return LockOpResult.conflict("");
        }
        DavLock active = existing.get();
        String expectedOldToken = WOPI_TOKEN_PREFIX + oldLockId;
        if (!expectedOldToken.equals(active.token())) {
            return LockOpResult.conflict(externalLockValue(active));
        }

        lockManager.unlock(path, expectedOldToken);
        String newToken = WOPI_TOKEN_PREFIX + newLockId;
        lockManager.acquireWithToken(
                path, newToken, "exclusive", "0", user.displayName(), wopiConfig.lockTimeoutSeconds(), user.userId()
        );
        EditSession prev = sessions.get(path);
        EditSession next = prev != null ? prev.withLockId(newLockId) : new EditSession(newLockId);
        next.contributors.add(user.userId());
        sessions.put(path, next);
        return LockOpResult.ok(newLockId);
    }

    public synchronized LockOpResult getLock(DavPath path) {
        Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
        if (existing.isEmpty()) {
            return LockOpResult.ok("");
        }
        return LockOpResult.ok(externalLockValue(existing.get()));
    }

    public synchronized LockOpResult refreshLock(DavPath path, String wopiLockId, WopiPrincipal user) {
        if (wopiLockId == null || wopiLockId.isBlank()) {
            return LockOpResult.badRequest("Missing X-WOPI-Lock header");
        }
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
        EditSession session = sessions.get(path);
        if (session != null) {
            session.contributors.add(user.userId());
        }
        return LockOpResult.ok(wopiLockId);
    }

    public synchronized UnlockResult unlock(
            DavPath path,
            String wopiLockId,
            WopiPrincipal user,
            DavRepository repo,
            DavPrincipal davPrincipal
    ) {
        if (wopiLockId == null || wopiLockId.isBlank()) {
            return UnlockResult.badRequest("Missing X-WOPI-Lock header");
        }
        Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
        if (existing.isEmpty()) {
            return UnlockResult.conflict("");
        }
        DavLock active = existing.get();
        String expectedToken = WOPI_TOKEN_PREFIX + wopiLockId;
        if (!expectedToken.equals(active.token())) {
            return UnlockResult.conflict(externalLockValue(active));
        }

        lockManager.unlock(path, expectedToken);
        EditSession session = sessions.remove(path);
        DavDocument finalized = null;

        if (session != null && repo instanceof DavVersionRepository vr) {
            boolean major = webDavConfig.filenet().checkinAsMajorVersion();
            if (session.reservationDirty) {
                finalized = vr.checkin(davPrincipal, path, major);
            } else if (session.anyMinorCommitted && major) {
                finalized = vr.promoteVersion(davPrincipal, path);
            }
            if (session.saveCount > 0) {
                AUDIT_LOG.infof("WOPI SESSION CLOSED path=%s saves=%d contributors=%s finalVersion=%s",
                        path,
                        session.saveCount,
                        session.contributors,
                        finalized != null ? finalized.versionLabel() : "unchanged");
            }
        }
        return UnlockResult.ok(finalized);
    }

    public synchronized PutResult putFile(
            DavPath path,
            String wopiLockId,
            WopiPrincipal user,
            DavRepository repo,
            DavPrincipal davPrincipal,
            InputStream content,
            long contentLength,
            String contentType,
            long existingSize
    ) {
        Optional<DavLock> existing = lockManager.findActiveExclusiveLock(path);
        if (existing.isPresent()) {
            DavLock active = existing.get();
            String expectedToken = wopiLockId != null ? WOPI_TOKEN_PREFIX + wopiLockId : "";
            if (!expectedToken.equals(active.token())) {
                return PutResult.conflict(externalLockValue(active));
            }
        } else if (existingSize > 0) {
            // WOPI spec: PutFile on non-empty unlocked file must fail with 409 and empty X-WOPI-Lock
            return PutResult.conflict("");
        }

        EditSession session = sessions.computeIfAbsent(path, p -> new EditSession(wopiLockId == null ? "" : wopiLockId));
        session.contributors.add(user.userId());
        session.saveCount++;

        Instant now = Instant.now();
        long intervalSeconds = effectiveCheckpointIntervalSeconds();
        DavDocument saved;

        if (repo instanceof DavVersionRepository vr) {
            if (intervalSeconds <= 0) {
                // Immediate Minor checkpoint on every PutFile
                vr.updateReservationContent(davPrincipal, path, content, contentLength, contentType);
                saved = vr.checkin(davPrincipal, path, false);
                session.reservationDirty = false;
                session.anyMinorCommitted = true;
                session.lastCheckpointAt = now;
            } else {
                // Write into FileNet Reservation; commit a Minor checkpoint only when >= intervalSeconds elapsed
                saved = vr.updateReservationContent(davPrincipal, path, content, contentLength, contentType);
                if (session.lastCheckpointAt != null
                        && Duration.between(session.lastCheckpointAt, now).getSeconds() >= intervalSeconds) {
                    saved = vr.checkin(davPrincipal, path, false);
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
            saved = repo.putDocument(davPrincipal, path, content, contentLength, contentType, null);
        }

        if (existing.isPresent()) {
            lockManager.markModified(path, Set.of(existing.get().token()));
        }
        return PutResult.ok(saved, Set.copyOf(session.contributors));
    }

    private long effectiveCheckpointIntervalSeconds() {
        Long override = checkpointIntervalOverrideSeconds;
        return override != null ? override : wopiConfig.minorCheckpointIntervalSeconds();
    }

    private static String externalLockValue(DavLock lock) {
        if (lock.token().startsWith(WOPI_TOKEN_PREFIX)) {
            return lock.token().substring(WOPI_TOKEN_PREFIX.length());
        }
        return "webdav:" + lock.owner();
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
