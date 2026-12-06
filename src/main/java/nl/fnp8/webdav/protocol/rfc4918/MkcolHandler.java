package nl.fnp8.webdav.protocol.rfc4918;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.lock.LockManager;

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
