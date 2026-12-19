package nl.ecm.gateway.protocol.webdav.rfc4918;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;

/**
 * RFC 9110 / RFC 4918 {@code HEAD}.
 */
@ApplicationScoped
public class HeadHandler implements WebDavMethodHandler {

    @Override
    public HttpMethod method() {
        return HttpMethod.HEAD;
    }

    @Override
    public boolean isWriteOperation() {
        return false;
    }

    @Override
    public void handle(DavContext ctx) {
        DavNode node = ctx.repository().find(ctx.principal(), ctx.path())
                .orElseThrow(() -> DavException.notFound("Resource not found: " + ctx.path()));

        if (GetHandler.matchesIfNoneMatch(ctx.header("If-None-Match"), node.etag())) {
            ctx.response()
                    .setStatusCode(304)
                    .putHeader("ETag", node.etag())
                    .putHeader("Last-Modified", DavContext.formatHttpDate(node.lastModifiedAt()))
                    .end();
            return;
        }

        var res = ctx.response()
                .setStatusCode(200)
                .putHeader("ETag", node.etag())
                .putHeader("Last-Modified", DavContext.formatHttpDate(node.lastModifiedAt()))
                .putHeader("Accept-Ranges", "bytes");

        if (node instanceof DavDocument doc) {
            res.putHeader("Content-Type", doc.contentType())
                    .putHeader("Content-Length", String.valueOf(doc.contentLength()));
        } else {
            res.putHeader("Content-Length", "0");
        }
        res.end();
    }
}
