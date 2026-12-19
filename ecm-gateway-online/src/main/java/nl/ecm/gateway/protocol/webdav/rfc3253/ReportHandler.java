package nl.ecm.gateway.protocol.webdav.rfc3253;

import java.util.List;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.xml.MultiStatusWriter;
import nl.ecm.gateway.protocol.webdav.xml.ReportRequest;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.port.DavVersionRepository;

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
