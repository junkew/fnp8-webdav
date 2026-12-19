package nl.ecm.gateway.core.port;

import java.time.Duration;
import java.time.Instant;

import nl.ecm.gateway.core.domain.DavPath;

/**
 * Active exclusive/shared lock record shared across WebDAV (RFC 4918) and WOPI (Collabora Online).
 */
public record DavLock(
        String token,
        DavPath path,
        String scope,
        String type,
        String depth,
        String owner,
        long timeoutSeconds,
        Instant expiresAt,
        String createdBy,
        boolean modified
) {

    public DavLock withModified(boolean newModified) {
        return new DavLock(token, path, scope, type, depth, owner, timeoutSeconds, expiresAt, createdBy, newModified);
    }

    public boolean isExpired(Instant now) {
        return now.isAfter(expiresAt);
    }

    public long remainingSeconds(Instant now) {
        long secs = Duration.between(now, expiresAt).getSeconds();
        return Math.max(0L, secs);
    }

    public boolean covers(DavPath target) {
        if (path.equals(target)) {
            return true;
        }
        return "infinity".equalsIgnoreCase(depth) && path.isAncestorOf(target);
    }
}
