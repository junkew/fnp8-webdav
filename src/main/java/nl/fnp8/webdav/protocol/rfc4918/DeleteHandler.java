package nl.fnp8.webdav.protocol.rfc4918;

import java.util.Set;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.lock.LockManager;

/**
 * RFC 4918 §9.6 {@code DELETE}.
 */
@ApplicationScoped
public class DeleteHandler implements WebDavMethodHandler {

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.DELETE;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        Set<String> tokens = ctx.submittedLockTokens();
        lockManager.assertUnlockedOrTokenValid(ctx.path(), tokens);
        lockManager.assertUnlockedOrTokenValid(ctx.path().parent(), tokens);

        ctx.repository().delete(ctx.principal(), ctx.path());
        tokens.forEach(t -> lockManager.unlock(ctx.path(), t));
        ctx.sendStatus(204);
    }
}
