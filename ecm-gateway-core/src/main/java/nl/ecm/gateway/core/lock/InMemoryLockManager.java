package nl.ecm.gateway.core.lock;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Typed;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;

/**
 * Thread-safe in-memory {@link LockManager} using a {@link ReentrantReadWriteLock} so concurrent
 * lock reads do not serialize virtual threads, with automatic expiration cleanup, ancestor-lock
 * enforcement, and cross-protocol WebDAV/WOPI token bridging.
 *
 * <p>Selected by {@link DelegatingLockManager} in single-pod / local dev / test mode.
 */
@ApplicationScoped
@Typed(InMemoryLockManager.class)
public class InMemoryLockManager implements LockManager {

    private final Map<String, DavLock> locksByToken = new ConcurrentHashMap<>();
    private final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock();

    public void clear() {
        rwLock.writeLock().lock();
        try {
            locksByToken.clear();
        } finally {
            rwLock.writeLock().unlock();
        }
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

    private static final long MIN_TIMEOUT_SECONDS = 1L;
    private static final long MAX_TIMEOUT_SECONDS = 86_400L;

    private static long clampTimeout(long timeoutSeconds) {
        return Math.max(MIN_TIMEOUT_SECONDS, Math.min(timeoutSeconds, MAX_TIMEOUT_SECONDS));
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
        rwLock.writeLock().lock();
        try {
            pruneExpiredLocked();
            DavLock sameToken = locksByToken.get(explicitToken);
            if (sameToken != null) {
                if (sameToken.covers(path)) {
                    DavLock refreshed = new DavLock(
                            sameToken.token(),
                            sameToken.path(),
                            sameToken.scope(),
                            sameToken.type(),
                            sameToken.depth(),
                            owner != null && !owner.isBlank() ? owner : sameToken.owner(),
                            safeTimeout,
                            Instant.now().plusSeconds(safeTimeout),
                            sameToken.createdBy(),
                            sameToken.modified()
                    );
                    locksByToken.put(explicitToken, refreshed);
                    return refreshed;
                }
                throw DavException.conflict("Lock token is already in use on another resource: " + sameToken.path());
            }
            for (DavLock existing : locksByToken.values()) {
                boolean overlaps = existing.covers(path)
                        || ("infinity".equalsIgnoreCase(depth) && path.isAncestorOf(existing.path()));
                if (overlaps && ("exclusive".equalsIgnoreCase(existing.scope()) || "exclusive".equalsIgnoreCase(scope))) {
                    throw DavException.locked("Resource is already exclusively locked: " + existing.path());
                }
            }

            Instant expires = Instant.now().plusSeconds(safeTimeout);
            DavLock lock = new DavLock(explicitToken, path, scope, "write", depth, owner, safeTimeout, expires, actor, false);
            locksByToken.put(explicitToken, lock);
            return lock;
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavLock refresh(DavPath path, String token, long timeoutSeconds) {
        long safeTimeout = clampTimeout(timeoutSeconds);
        rwLock.writeLock().lock();
        try {
            pruneExpiredLocked();
            DavLock existing = locksByToken.get(token);
            if (existing == null || !existing.covers(path)) {
                throw DavException.preconditionFailed("Lock token not found or expired: " + token, "lock-token-matches-request-uri");
            }
            DavLock refreshed = new DavLock(
                    existing.token(),
                    existing.path(),
                    existing.scope(),
                    existing.type(),
                    existing.depth(),
                    existing.owner(),
                    safeTimeout,
                    Instant.now().plusSeconds(safeTimeout),
                    existing.createdBy(),
                    existing.modified()
            );
            locksByToken.put(token, refreshed);
            return refreshed;
        } finally {
            rwLock.writeLock().unlock();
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
        rwLock.writeLock().lock();
        try {
            pruneExpiredLocked();
            DavLock existing = locksByToken.get(oldToken);
            if (existing == null || !existing.covers(path)) {
                throw DavException.conflict("Active lock does not match expected old token");
            }
            if (!oldToken.equals(newToken) && locksByToken.containsKey(newToken)) {
                throw DavException.conflict("New lock token is already active on another resource");
            }
            locksByToken.remove(oldToken);
            DavLock next = new DavLock(
                    newToken,
                    existing.path(),
                    existing.scope(),
                    existing.type(),
                    existing.depth(),
                    owner != null && !owner.isBlank() ? owner : existing.owner(),
                    safeTimeout,
                    Instant.now().plusSeconds(safeTimeout),
                    actor != null && !actor.isBlank() ? actor : existing.createdBy(),
                    existing.modified()
            );
            locksByToken.put(newToken, next);
            return next;
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public Optional<DavLock> unlock(DavPath path, String token) {
        rwLock.writeLock().lock();
        try {
            pruneExpiredLocked();
            DavLock existing = locksByToken.get(token);
            if (existing == null || !existing.covers(path)) {
                return Optional.empty();
            }
            locksByToken.remove(token);
            return Optional.of(existing);
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public List<DavLock> activeLocksFor(DavPath path) {
        Instant now = Instant.now();
        rwLock.readLock().lock();
        try {
            List<DavLock> matched = new ArrayList<>();
            for (DavLock lock : locksByToken.values()) {
                if (!lock.isExpired(now) && lock.covers(path)) {
                    matched.add(lock);
                }
            }
            return matched;
        } finally {
            rwLock.readLock().unlock();
        }
    }

    @Override
    public Optional<DavLock> findActiveExclusiveLock(DavPath path) {
        Instant now = Instant.now();
        rwLock.readLock().lock();
        try {
            for (DavLock lock : locksByToken.values()) {
                if (!lock.isExpired(now) && lock.covers(path) && "exclusive".equalsIgnoreCase(lock.scope())) {
                    return Optional.of(lock);
                }
            }
            return Optional.empty();
        } finally {
            rwLock.readLock().unlock();
        }
    }

    @Override
    public void assertUnlockedOrTokenValid(DavPath path, Set<String> submittedTokens) {
        Instant now = Instant.now();
        rwLock.readLock().lock();
        try {
            for (DavLock lock : locksByToken.values()) {
                if (!lock.isExpired(now) && lock.covers(path) && "exclusive".equalsIgnoreCase(lock.scope())) {
                    if (submittedTokens == null || !submittedTokens.contains(lock.token())) {
                        throw DavException.locked("Resource is locked by " + lock.owner() + " (" + lock.path() + ")");
                    }
                }
            }
        } finally {
            rwLock.readLock().unlock();
        }
    }

    @Override
    public void assertSubtreeUnlockedOrTokenValid(DavPath rootPath, Set<String> submittedTokens) {
        Instant now = Instant.now();
        rwLock.readLock().lock();
        try {
            for (DavLock lock : locksByToken.values()) {
                if (!lock.isExpired(now)
                        && "exclusive".equalsIgnoreCase(lock.scope())
                        && (lock.covers(rootPath) || (rootPath != null && rootPath.isAncestorOf(lock.path())))) {
                    if (submittedTokens == null || !submittedTokens.contains(lock.token())) {
                        throw DavException.locked("Resource or descendant is locked by " + lock.owner() + " (" + lock.path() + ")");
                    }
                }
            }
        } finally {
            rwLock.readLock().unlock();
        }
    }

    @Override
    public void markModified(DavPath path, Set<String> submittedTokens) {
        rwLock.writeLock().lock();
        try {
            pruneExpiredLocked();
            for (Map.Entry<String, DavLock> entry : locksByToken.entrySet()) {
                DavLock lock = entry.getValue();
                if (lock.covers(path) && (submittedTokens == null || submittedTokens.isEmpty() || submittedTokens.contains(lock.token()))) {
                    entry.setValue(lock.withModified(true));
                }
            }
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    private void pruneExpiredLocked() {
        Instant now = Instant.now();
        locksByToken.entrySet().removeIf(e -> e.getValue().isExpired(now));
    }
}
