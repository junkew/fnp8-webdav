package nl.fnp8.webdav.protocol.rfc3253;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavVersionRepository;

/**
 * RFC 3253 §4.4 {@code CHECKIN} — checks in the active FileNet P8 Reservation as a new version.
 */
@ApplicationScoped
public class CheckinHandler implements WebDavMethodHandler {

    @Override
    public HttpMethod method() {
        return HttpMethod.CHECKIN;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) {
        DavVersionRepository vr = ctx.versionRepository()
                .orElseThrow(() -> DavException.notImplemented("Backend does not support CHECKIN"));
        boolean major = ctx.config().filenet().checkinAsMajorVersion();
        DavDocument checkedIn = vr.checkin(ctx.principal(), ctx.path(), major);
        ctx.response()
                .setStatusCode(201)
                .putHeader("ETag", checkedIn.etag())
                .end();
    }
}
