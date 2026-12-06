package nl.fnp8.webdav.protocol.rfc4918;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.lock.LockManager;
import nl.fnp8.webdav.spi.DavPath;

/**
 * RFC 4918 §9.8 {@code COPY}.
 */
@ApplicationScoped
public class CopyHandler implements WebDavMethodHandler {

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.COPY;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        DavPath dest = ctx.destinationPath();
        boolean overwrite = ctx.overwrite();
        lockManager.assertUnlockedOrTokenValid(dest, ctx.submittedLockTokens());
        lockManager.assertUnlockedOrTokenValid(dest.parent(), ctx.submittedLockTokens());

        boolean existed = ctx.repository().find(ctx.principal(), dest).isPresent();
        ctx.repository().copy(ctx.principal(), ctx.path(), dest, overwrite);
        ctx.sendStatus(existed ? 204 : 201);
    }
}
