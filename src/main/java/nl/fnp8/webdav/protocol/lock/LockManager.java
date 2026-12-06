package nl.fnp8.webdav.protocol.lock;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import nl.fnp8.webdav.spi.DavPath;

/**
 * SPI for RFC 4918 Class 2 WebDAV lock state management.
 */
public interface LockManager {

    DavLock acquire(DavPath path, String scope, String depth, String owner, long timeoutSeconds, String actor);

    /**
     * Acquires (or idempotently refreshes if already held by {@code explicitToken}) an exclusive/shared lock
     * using a caller-provided token — enables cross-protocol locking between WebDAV and WOPI.
     */
    DavLock acquireWithToken(
            DavPath path,
            String explicitToken,
            String scope,
            String depth,
            String owner,
            long timeoutSeconds,
            String actor
    );

    DavLock refresh(DavPath path, String token, long timeoutSeconds);

    Optional<DavLock> unlock(DavPath path, String token);

    List<DavLock> activeLocksFor(DavPath path);

    Optional<DavLock> findActiveExclusiveLock(DavPath path);

    /**
     * Checks whether mutating {@code path} is blocked by an exclusive lock not matched by {@code submittedTokens}.
     */
    void assertUnlockedOrTokenValid(DavPath path, Set<String> submittedTokens);

    /**
     * Marks matching lock(s) on {@code path} as having received content updates via {@code PUT}.
     */
    void markModified(DavPath path, Set<String> submittedTokens);
}
