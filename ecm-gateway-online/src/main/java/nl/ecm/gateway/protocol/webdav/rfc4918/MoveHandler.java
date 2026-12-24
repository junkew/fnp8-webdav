package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.util.Set;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.convention.OfficeTempFileClassifier;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.WebDavRouterRegistrar;

/**
 * RFC 4918 §9.9 {@code MOVE}.
 */
@ApplicationScoped
public class MoveHandler implements WebDavMethodHandler {

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.MOVE;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        DavPath dest = ctx.destinationPath();
        if (ctx.path().equals(dest) || ctx.path().isAncestorOf(dest)) {
            throw nl.ecm.gateway.core.domain.DavException.forbidden("Cannot move a resource into itself or its descendant");
        }
        boolean overwrite = ctx.overwrite();
        Set<String> tokens = ctx.submittedLockTokens();

        lockManager.assertSubtreeUnlockedOrTokenValid(ctx.path(), tokens);
        lockManager.assertUnlockedOrTokenValid(ctx.path().parent(), tokens);
        lockManager.assertSubtreeUnlockedOrTokenValid(dest, tokens);
        lockManager.assertUnlockedOrTokenValid(dest.parent(), tokens);

        boolean existed = ctx.repository().find(ctx.principal(), dest).isPresent();
        ctx.repository().move(ctx.principal(), ctx.path(), dest, overwrite);
        tokens.forEach(t -> lockManager.unlock(ctx.path(), t));
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(dest)) {
            // Virtual Safe-Save backup MOVE (e.g. doc.docx -> 6764208E.tmp): keep OpenSearch entry intact
            ctx.putAttribute(WebDavRouterRegistrar.CTX_SKIP_OPENSEARCH_INDEX, Boolean.TRUE);
        } else {
            ctx.putAttribute(WebDavRouterRegistrar.CTX_DESTINATION_PATH, dest);
        }
        ctx.sendStatus(existed ? 204 : 201);
    }
}
