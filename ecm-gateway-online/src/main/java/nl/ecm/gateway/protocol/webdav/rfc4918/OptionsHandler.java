package nl.ecm.gateway.protocol.webdav.rfc4918;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.WebDavMethodRegistry;

/**
 * RFC 4918 §10.1 {@code OPTIONS}: dynamically advertises all registered RFC methods and DAV compliance classes.
 */
@ApplicationScoped
public class OptionsHandler implements WebDavMethodHandler {

    @Inject
    WebDavMethodRegistry registry;

    @Override
    public HttpMethod method() {
        return HttpMethod.OPTIONS;
    }

    @Override
    public boolean isWriteOperation() {
        return false;
    }

    @Override
    public void handle(DavContext ctx) {
        String allow = registry.allowHeader(ctx.repository());
        String dav = registry.davComplianceHeader(ctx.repository());

        var res = ctx.response()
                .setStatusCode(200)
                .putHeader("Allow", allow)
                .putHeader("Public", allow)
                .putHeader("DAV", dav)
                .putHeader("Accept-Ranges", "bytes")
                .putHeader("Content-Length", "0");

        if (!ctx.repository().isReadOnly()
                && ctx.config() != null
                && ctx.config().webdav() != null
                && ctx.config().webdav().chunkedUploads() != null
                && ctx.config().webdav().chunkedUploads().enabled()) {
            res.putHeader("OC-Chunked", "1");
            String prefix = ctx.config().webdav().chunkedUploads().stagingPrefix();
            if (prefix != null && !prefix.isBlank()) {
                res.putHeader("X-ECM-Chunked-Upload-Prefix", prefix.trim());
            }
        }
        res.end();
    }
}
