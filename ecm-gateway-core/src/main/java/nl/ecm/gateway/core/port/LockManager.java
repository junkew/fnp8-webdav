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

    Optional<DavLock> unlock(DavPath path, String token);

    List<DavLock> activeLocksFor(DavPath path);

    Optional<DavLock> findActiveExclusiveLock(DavPath path);

    void assertUnlockedOrTokenValid(DavPath path, Set<String> submittedTokens);

    void markModified(DavPath path, Set<String> submittedTokens);
}
