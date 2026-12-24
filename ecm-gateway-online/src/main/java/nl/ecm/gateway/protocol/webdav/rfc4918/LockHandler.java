package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.io.InputStream;
import java.util.List;
import java.util.Optional;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.convention.OfficeTempFileClassifier;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.xml.LockRequest;
import nl.ecm.gateway.protocol.webdav.xml.LockResponseWriter;

/**
 * RFC 4918 §9.10 {@code LOCK} with optional FileNet Checkout/Reservation integration under
 * {@link VersioningPolicy#LOCK_BASED}.
 */
@ApplicationScoped
public class LockHandler implements WebDavMethodHandler {

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.LOCK;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        LockRequest req = LockRequest.parse(
                ctx.requestBodyAsString(),
                ctx.header("Timeout"),
                ctx.principal().userId()
        );

        if (req.refresh()) {
            String token = ctx.submittedLockToken()
                    .orElseThrow(() -> DavException.badRequest("LOCK refresh requires an If header with a lock token"));
            for (DavLock active : lockManager.activeLocksFor(ctx.path())) {
                if (active.token().equals(token) && !isLockOwnerOrAdmin(active, ctx.principal())) {
                    throw DavException.forbidden("Only the lock owner or an administrator may refresh this lock");
                }
            }
            DavLock refreshed = lockManager.refresh(ctx.path(), token, req.timeoutSeconds());
            ctx.putHeader("Lock-Token", "<" + refreshed.token() + ">");
            ctx.sendXml(200, LockResponseWriter.writeLockResponse(refreshed));
            return;
        }

        String rawDepth = ctx.header("Depth");
        String depth = "0".equals(rawDepth) ? "0" : "infinity";

        Optional<DavNode> existing = ctx.repository().find(ctx.principal(), ctx.path());
        boolean createdEmpty = false;
        if (existing.isEmpty()) {
            // RFC 4918 §7.3: LOCK on an unmapped URL creates an empty resource and locks it
            ctx.repository().putDocument(
                    ctx.principal(), ctx.path(), InputStream.nullInputStream(), 0L, "application/octet-stream", null
            );
            existing = ctx.repository().find(ctx.principal(), ctx.path());
            createdEmpty = true;
        }

        DavLock lock = lockManager.acquire(
                ctx.path(), req.scope(), depth, req.owner(), req.timeoutSeconds(), ctx.principal().userId()
        );

        // Under LOCK_BASED versioning, locking a FileNet document checks it out (creates Reservation)
        if (!OfficeTempFileClassifier.isOfficeTempOrLockFile(ctx.path())
                && ctx.repository().versioningPolicy() == VersioningPolicy.LOCK_BASED
                && existing.isPresent()
                && existing.get() instanceof DavDocument doc
                && !doc.checkedOut()) {
            ctx.versionRepository().ifPresent(vr -> vr.checkout(ctx.principal(), ctx.path()));
        }

        ctx.putHeader("Lock-Token", "<" + lock.token() + ">");
        ctx.sendXml(createdEmpty ? 201 : 200, LockResponseWriter.writeLockResponse(lock));
    }

    static boolean isLockOwnerOrAdmin(DavLock lock, GatewayPrincipal principal) {
        if (lock == null || principal == null) {
            return false;
        }
        String creator = lock.createdBy();
        if (creator == null || creator.isBlank() || creator.equalsIgnoreCase(principal.userId())) {
            return true;
        }
        return principal.hasAnyRoleOrGroup(List.of("admin", "p8admin", "p8admins", "fnp8-admin", "ecm-admins"));
    }
}
