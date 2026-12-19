package nl.ecm.gateway.protocol.webdav.rfc3253;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.port.DavVersionRepository;

/**
 * RFC 3253 §4.3 {@code CHECKOUT} — creates a FileNet P8 Reservation.
 */
@ApplicationScoped
public class CheckoutHandler implements WebDavMethodHandler {

    @Override
    public HttpMethod method() {
        return HttpMethod.CHECKOUT;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        DavVersionRepository vr = ctx.versionRepository()
                .orElseThrow(() -> DavException.notImplemented("Backend does not support CHECKOUT"));
        DavDocument checkedOut = vr.checkout(ctx.principal(), ctx.path());
        ctx.response()
                .setStatusCode(200)
                .putHeader("ETag", checkedOut.etag())
                .end();
    }
}
