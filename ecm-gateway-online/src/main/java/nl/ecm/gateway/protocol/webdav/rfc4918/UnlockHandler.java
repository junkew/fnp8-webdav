package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.util.Optional;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.convention.OfficeTempFileClassifier;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;

/**
 * RFC 4918 §9.11 {@code UNLOCK} — releases lock and finalizes versions cleanly according to
 * the backend-agnostic {@link VersioningPolicy} ({@code LOCK_BASED} or {@code MINOR_ON_PUT}).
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

        for (DavLock active : lockManager.activeLocksFor(ctx.path())) {
            if (active.token().equals(token) && !LockHandler.isLockOwnerOrAdmin(active, ctx.principal())) {
                throw DavException.forbidden("Only the lock owner or an administrator may unlock this resource");
            }
        }

        Optional<DavLock> unlocked = lockManager.unlock(ctx.path(), token);
        if (unlocked.isEmpty()) {
            throw DavException.conflict("No active lock matching token " + token + " on " + ctx.path());
        }

        VersioningPolicy policy = ctx.repository().versioningPolicy();
        boolean promoteMajor = ctx.config().versioning().checkinAsMajorVersion();

        if (!OfficeTempFileClassifier.isOfficeTempOrLockFile(ctx.path())) {
            if (policy == VersioningPolicy.LOCK_BASED) {
                Optional<DavNode> node = ctx.repository().find(ctx.principal(), ctx.path());
                if (node.isPresent() && node.get() instanceof DavDocument doc && doc.checkedOut()) {
                    if (unlocked.get().modified()) {
                        ctx.versionRepository().ifPresent(vr -> vr.checkin(ctx.principal(), ctx.path(), promoteMajor));
                    } else {
                        ctx.versionRepository().ifPresent(vr -> vr.uncheckout(ctx.principal(), ctx.path()));
                    }
                }
            } else if (policy == VersioningPolicy.MINOR_ON_PUT && unlocked.get().modified() && promoteMajor) {
                ctx.versionRepository().ifPresent(vr -> vr.promoteVersion(ctx.principal(), ctx.path()));
            }
        }

        ctx.sendStatus(204);
    }
}
