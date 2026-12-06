package nl.fnp8.webdav.protocol.rfc3253;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavVersionRepository;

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
