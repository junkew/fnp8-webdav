package nl.fnp8.webdav.protocol.rfc4918;

import java.util.Optional;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.lock.DavLock;
import nl.fnp8.webdav.protocol.lock.LockManager;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.VersioningPolicy;

/**
 * RFC 4918 §9.11 {@code UNLOCK} — releases lock and checks in the FileNet Reservation when
 * {@link VersioningPolicy#LOCK_BASED} is active.
 */
@ApplicationScoped
public class UnlockHandler implements WebDavMethodHandler {

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.UNLOCK;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        String token = ctx.submittedLockToken()
                .orElseThrow(() -> DavException.badRequest("UNLOCK requires a Lock-Token header"));

        Optional<DavLock> unlocked = lockManager.unlock(ctx.path(), token);
        if (unlocked.isEmpty()) {
            throw DavException.conflict("No active lock matching token " + token + " on " + ctx.path());
        }

        VersioningPolicy policy = ctx.repository().versioningPolicy();
        if (policy == VersioningPolicy.LOCK_BASED) {
            Optional<DavNode> node = ctx.repository().find(ctx.principal(), ctx.path());
            if (node.isPresent() && node.get() instanceof DavDocument doc && doc.checkedOut()) {
                if (unlocked.get().modified()) {
                    boolean major = ctx.config().filenet().checkinAsMajorVersion();
                    ctx.versionRepository().ifPresent(vr -> vr.checkin(ctx.principal(), ctx.path(), major));
                } else {
                    // Client only read/probed without writing content via PUT -> cancel empty FileNet Reservation
                    ctx.versionRepository().ifPresent(vr -> vr.uncheckout(ctx.principal(), ctx.path()));
                }
            }
        } else if (policy == VersioningPolicy.MINOR_ON_PUT
                && unlocked.get().modified()
                && ctx.config().filenet().checkinAsMajorVersion()) {
            // Promote the latest Minor (Ctrl+S / AutoSave) version to a released Major version on clean close
            ctx.versionRepository().ifPresent(vr -> vr.promoteVersion(ctx.principal(), ctx.path()));
        }

        ctx.sendStatus(204);
    }
}
