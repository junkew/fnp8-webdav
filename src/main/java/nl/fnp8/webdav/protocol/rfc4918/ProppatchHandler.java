package nl.fnp8.webdav.protocol.rfc4918;

import java.util.Map;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.lock.LockManager;
import nl.fnp8.webdav.protocol.xml.MultiStatusWriter;
import nl.fnp8.webdav.protocol.xml.ProppatchRequest;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.DavPropertyName;

/**
 * RFC 4918 §9.2 {@code PROPPATCH} — updates FileNet custom properties ({@code urn:filenet:p8:props}) and dead properties.
 */
@ApplicationScoped
public class ProppatchHandler implements WebDavMethodHandler {

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.PROPPATCH;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        lockManager.assertUnlockedOrTokenValid(ctx.path(), ctx.submittedLockTokens());

        DavNode node = ctx.repository().find(ctx.principal(), ctx.path())
                .orElseThrow(() -> DavException.notFound("Resource not found: " + ctx.path()));

        ProppatchRequest req = ProppatchRequest.parse(ctx.requestBodyAsString());
        Map<DavPropertyName, Integer> results = ctx.repository().updateProperties(
                ctx.principal(), ctx.path(), req.updates()
        );

        String xml = MultiStatusWriter.writeProppatch(node.path(), node.isCollection(), results);
        ctx.sendXml(207, xml);
    }
}
