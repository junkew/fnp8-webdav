package nl.ecm.gateway.protocol.webdav.rfc4918;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.WebDavRouterRegistrar;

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
        ctx.routingContext().put(WebDavRouterRegistrar.CTX_DESTINATION_PATH, dest);
        ctx.sendStatus(existed ? 204 : 201);
    }
}
