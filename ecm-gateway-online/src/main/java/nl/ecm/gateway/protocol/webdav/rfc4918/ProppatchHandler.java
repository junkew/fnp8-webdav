package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.util.Map;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.protocol.webdav.xml.MultiStatusWriter;
import nl.ecm.gateway.protocol.webdav.xml.ProppatchRequest;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;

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
