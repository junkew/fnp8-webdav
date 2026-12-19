package nl.ecm.gateway.protocol.webdav.rfc4918;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.core.port.LockManager;

/**
 * RFC 4918 §9.3 {@code MKCOL}.
 */
@ApplicationScoped
public class MkcolHandler implements WebDavMethodHandler {

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.MKCOL;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        lockManager.assertUnlockedOrTokenValid(ctx.path().parent(), ctx.submittedLockTokens());
        ctx.repository().createCollection(ctx.principal(), ctx.path());
        ctx.sendStatus(201);
    }
}
