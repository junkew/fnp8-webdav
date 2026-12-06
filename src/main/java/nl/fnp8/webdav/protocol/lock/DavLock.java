package nl.fnp8.webdav.protocol.lock;

import java.time.Duration;
import java.time.Instant;

import nl.fnp8.webdav.spi.DavPath;

/**
 * Active RFC 4918 WebDAV lock record.
 *
 * <p>{@code modified} tracks whether actual document content was written via {@code PUT} while holding
 * this lock, so {@code UNLOCK} performs FileNet {@code checkin()} only when modified and
 * {@code uncheckout()} when the client merely opened/read the document.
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
