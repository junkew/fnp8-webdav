package nl.fnp8.webdav.protocol.lock;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.enterprise.context.ApplicationScoped;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavPath;

/**
 * Thread-safe in-memory {@link LockManager} with automatic expiration cleanup and ancestor-lock enforcement.
 */
@ApplicationScoped
public class InMemoryLockManager implements LockManager {

    private final Map<String, DavLock> locksByToken = new ConcurrentHashMap<>();

    public void clear() {
        locksByToken.clear();
    }

    @Override
    public synchronized DavLock acquire(
            DavPath path,
            String scope,
            String depth,
            String owner,
            long timeoutSeconds,
            String actor
    ) {
        pruneExpired();
        for (DavLock existing : locksByToken.values()) {
            boolean overlaps = existing.covers(path)
                    || ("infinity".equalsIgnoreCase(depth) && path.isAncestorOf(existing.path()));
            if (overlaps && ("exclusive".equalsIgnoreCase(existing.scope()) || "exclusive".equalsIgnoreCase(scope))) {
                throw DavException.locked("Resource is already exclusively locked: " + existing.path());
            }
        }

        String token = "opaquelocktoken:" + UUID.randomUUID();
        return acquireWithToken(path, token, scope, depth, owner, timeoutSeconds, actor);
    }

    @Override
    public synchronized DavLock acquireWithToken(
            DavPath path,
            String explicitToken,
            String scope,
            String depth,
            String owner,
            long timeoutSeconds,
            String actor
    ) {
        pruneExpired();
        DavLock sameToken = locksByToken.get(explicitToken);
        if (sameToken != null && sameToken.covers(path)) {
            DavLock refreshed = new DavLock(
                    sameToken.token(),
                    sameToken.path(),
                    sameToken.scope(),
                    sameToken.type(),
                    sameToken.depth(),
                    owner != null && !owner.isBlank() ? owner : sameToken.owner(),
                    timeoutSeconds,
                    Instant.now().plusSeconds(timeoutSeconds),
                    sameToken.createdBy(),
                    sameToken.modified()
            );
            locksByToken.put(explicitToken, refreshed);
            return refreshed;
        }
        for (DavLock existing : locksByToken.values()) {
            boolean overlaps = existing.covers(path)
                    || ("infinity".equalsIgnoreCase(depth) && path.isAncestorOf(existing.path()));
            if (overlaps && ("exclusive".equalsIgnoreCase(existing.scope()) || "exclusive".equalsIgnoreCase(scope))) {
                throw DavException.locked("Resource is already exclusively locked: " + existing.path());
            }
        }

        Instant expires = Instant.now().plusSeconds(timeoutSeconds);
        DavLock lock = new DavLock(explicitToken, path, scope, "write", depth, owner, timeoutSeconds, expires, actor, false);
        locksByToken.put(explicitToken, lock);
        return lock;
    }

    @Override
    public synchronized DavLock refresh(DavPath path, String token, long timeoutSeconds) {
        pruneExpired();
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
                timeoutSeconds,
                Instant.now().plusSeconds(timeoutSeconds),
                existing.createdBy(),
                existing.modified()
        );
        locksByToken.put(token, refreshed);
        return refreshed;
    }

    @Override
    public synchronized Optional<DavLock> unlock(DavPath path, String token) {
        pruneExpired();
        DavLock existing = locksByToken.get(token);
        if (existing == null || !existing.covers(path)) {
            return Optional.empty();
        }
        locksByToken.remove(token);
        return Optional.of(existing);
    }

    @Override
    public synchronized List<DavLock> activeLocksFor(DavPath path) {
        pruneExpired();
        List<DavLock> matched = new ArrayList<>();
        for (DavLock lock : locksByToken.values()) {
            if (lock.covers(path)) {
                matched.add(lock);
            }
        }
        return matched;
    }

    @Override
    public synchronized Optional<DavLock> findActiveExclusiveLock(DavPath path) {
        pruneExpired();
        for (DavLock lock : locksByToken.values()) {
            if (lock.covers(path) && "exclusive".equalsIgnoreCase(lock.scope())) {
                return Optional.of(lock);
            }
        }
        return Optional.empty();
    }

    @Override
    public synchronized void assertUnlockedOrTokenValid(DavPath path, Set<String> submittedTokens) {
        pruneExpired();
        for (DavLock lock : locksByToken.values()) {
            if (lock.covers(path) && "exclusive".equalsIgnoreCase(lock.scope())) {
                if (submittedTokens == null || !submittedTokens.contains(lock.token())) {
                    throw DavException.locked("Resource is locked by " + lock.owner() + " (" + lock.path() + ")");
                }
            }
        }
    }

    @Override
    public synchronized void markModified(DavPath path, Set<String> submittedTokens) {
        pruneExpired();
        for (Map.Entry<String, DavLock> entry : locksByToken.entrySet()) {
            DavLock lock = entry.getValue();
            if (lock.covers(path) && (submittedTokens == null || submittedTokens.isEmpty() || submittedTokens.contains(lock.token()))) {
                entry.setValue(lock.withModified(true));
            }
        }
    }

    private void pruneExpired() {
        Instant now = Instant.now();
        locksByToken.entrySet().removeIf(e -> e.getValue().isExpired(now));
    }
}
