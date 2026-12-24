package nl.ecm.gateway.core.port;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.domain.DavPath;

/**
 * Shared cross-protocol Lock Manager SPI supporting both WebDAV (RFC 4918 Class 2) and WOPI locks.
 */
public interface LockManager {

    DavLock acquire(DavPath path, String scope, String depth, String owner, long timeoutSeconds, String actor);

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

    /**
     * Atomically replaces an existing exclusive lock token on {@code path} with {@code newToken}
     * (used by WOPI {@code UNLOCK_AND_RELOCK} to eliminate lock-steal races across pods).
     */
    DavLock relock(
            DavPath path,
            String oldToken,
            String newToken,
            String owner,
            long timeoutSeconds,
            String actor
    );

    Optional<DavLock> unlock(DavPath path, String token);

    List<DavLock> activeLocksFor(DavPath path);

    Optional<DavLock> findActiveExclusiveLock(DavPath path);

    void assertUnlockedOrTokenValid(DavPath path, Set<String> submittedTokens);

    /**
     * Ensures neither {@code rootPath} nor any descendant under {@code rootPath/} holds an active
     * exclusive lock unless the matching lock token is included in {@code submittedTokens}
     * (required by RFC 4918 for {@code DELETE}, {@code MOVE}, and overwriting {@code COPY}).
     */
    default void assertSubtreeUnlockedOrTokenValid(DavPath rootPath, Set<String> submittedTokens) {
        assertUnlockedOrTokenValid(rootPath, submittedTokens);
    }

    void markModified(DavPath path, Set<String> submittedTokens);
}
