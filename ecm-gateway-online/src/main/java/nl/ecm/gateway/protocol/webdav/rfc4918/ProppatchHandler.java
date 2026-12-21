package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.util.LinkedHashMap;
import java.util.Map;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.WebDavRouterRegistrar;
import nl.ecm.gateway.protocol.webdav.xml.MultiStatusWriter;
import nl.ecm.gateway.protocol.webdav.xml.ProppatchRequest;

/**
 * RFC 4918 §9.2 {@code PROPPATCH} — updates FileNet custom properties ({@code urn:filenet:p8:props}) and dead properties.
 */
@ApplicationScoped
public class ProppatchHandler implements WebDavMethodHandler {

    private static final String WIN32_NS = "urn:schemas-microsoft-com:";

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

        ProppatchRequest req = ProppatchRequest.parse(ctx.requestBodyAsString());
        boolean win32Only = ctx.config().webdav().msWdvmeEnabled()
                && !req.updates().isEmpty()
                && req.updates().stream().allMatch(u -> WIN32_NS.equals(u.name().namespaceUri()));

        if (win32Only) {
            // Ephemeral Windows Win32 timestamps/attributes never alter ECM search index content or metadata.
            ctx.routingContext().put(WebDavRouterRegistrar.CTX_SKIP_OPENSEARCH_INDEX, Boolean.TRUE);

            // Fast path for FileNet when the client already holds an active lock on the file (e.g. Windows
            // MiniRedir's 2x PROPPATCH per uploaded file): FileNet does not persist Win32 dead properties,
            // so we avoid 2 redundant SOAP roundtrips (~300ms per file) with zero loss of semantics.
            if ("filenet".equals(ctx.repository().backendName())
                    && (!(ctx.repository() instanceof FilteringDavRepository fRepo) || !fRepo.isVirtualInfoFile(ctx.path()))
                    && !lockManager.activeLocksFor(ctx.path()).isEmpty()) {
                Map<DavPropertyName, Integer> ok = new LinkedHashMap<>();
                for (DavPropertyUpdate u : req.updates()) {
                    ok.put(u.name(), 200);
                }
                String xml = MultiStatusWriter.writeProppatch(ctx.path(), false, ok);
                ctx.sendXml(207, xml);
                return;
            }
        }

        DavNode node = ctx.repository().find(ctx.principal(), ctx.path())
                .orElseThrow(() -> DavException.notFound("Resource not found: " + ctx.path()));

        Map<DavPropertyName, Integer> results = ctx.repository().updateProperties(
                ctx.principal(), ctx.path(), req.updates()
        );

        String xml = MultiStatusWriter.writeProppatch(node.path(), node.isCollection(), results);
        ctx.sendXml(207, xml);
    }
}
