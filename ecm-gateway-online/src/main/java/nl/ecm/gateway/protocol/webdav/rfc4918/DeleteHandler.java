package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.util.Set;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.convention.OfficeTempFileClassifier;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.WebDavRouterRegistrar;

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
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(ctx.path())) {
            ctx.routingContext().put(WebDavRouterRegistrar.CTX_SKIP_OPENSEARCH_INDEX, Boolean.TRUE);
        }
        ctx.sendStatus(204);
    }
}
