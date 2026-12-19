package nl.ecm.gateway.protocol.webdav.rfc3253;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.port.DavVersionRepository;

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
        boolean major = ctx.config().versioning().checkinAsMajorVersion();
        DavDocument checkedIn = vr.checkin(ctx.principal(), ctx.path(), major);
        ctx.response()
                .setStatusCode(201)
                .putHeader("ETag", checkedIn.etag())
                .end();
    }
}
