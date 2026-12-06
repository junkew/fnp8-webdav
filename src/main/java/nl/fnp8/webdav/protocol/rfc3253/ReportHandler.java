package nl.fnp8.webdav.protocol.rfc3253;

import java.util.List;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.xml.MultiStatusWriter;
import nl.fnp8.webdav.protocol.xml.ReportRequest;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavVersion;
import nl.fnp8.webdav.spi.DavVersionRepository;

/**
 * RFC 3253 §3.6 & §3.7 {@code REPORT} handler supporting {@code DAV:version-tree}
 * (maps directly to FileNet P8 {@code VersionSeries}).
 */
@ApplicationScoped
public class ReportHandler implements WebDavMethodHandler {

    @Override
    public HttpMethod method() {
        return HttpMethod.REPORT;
    }

    @Override
    public boolean isWriteOperation() {
        return false;
    }

    @Override
    public void handle(DavContext ctx) {
        ReportRequest request = ReportRequest.parse(ctx.requestBodyAsString());
        if (!request.isVersionTree()) {
            throw DavException.preconditionFailed(
                    "Unsupported REPORT type: {" + request.reportNamespace() + "}" + request.reportLocalName(),
                    "supported-report"
            );
        }

        DavVersionRepository versionRepo = ctx.versionRepository()
                .orElseThrow(() -> DavException.notImplemented("Active backend does not support RFC 3253 versioning"));

        List<DavVersion> versions = versionRepo.listVersions(ctx.principal(), ctx.path());
        String xml = MultiStatusWriter.writeVersionTree(ctx.path(), versions);
        ctx.sendXml(207, xml);
    }
}
