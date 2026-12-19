package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.util.ArrayList;
import java.util.List;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.props.PropertyResolver;
import nl.ecm.gateway.protocol.webdav.xml.MultiStatusWriter;
import nl.ecm.gateway.protocol.webdav.xml.MultiStatusWriter.PropfindEntry;
import nl.ecm.gateway.protocol.webdav.xml.PropfindRequest;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.WebDavAuthFilter;

/**
 * RFC 4918 §9.1 {@code PROPFIND} supporting {@code Depth: 0}, {@code 1}, and guarded {@code infinity}
 * with anti-amplification entry limits.
 */
@ApplicationScoped
public class PropfindHandler implements WebDavMethodHandler {

    private static final int MAX_INFINITY_DEPTH = 4;

    @Inject
    PropertyResolver propertyResolver;

    @Inject
    SecurityAlertEmitter alertEmitter;

    @Override
    public HttpMethod method() {
        return HttpMethod.PROPFIND;
    }

    @Override
    public boolean isWriteOperation() {
        return false;
    }

    @Override
    public void handle(DavContext ctx) {
        PropfindRequest request = PropfindRequest.parse(ctx.requestBodyAsString());
        int depth = ctx.depth(1);
        if (depth == Integer.MAX_VALUE && !ctx.config().security().allowInfinityPropfind()) {
            alertEmitter.emit(
                    SecurityAlertEmitter.AlertType.PROPFIND_LIMIT_EXCEEDED,
                    SecurityAlertEmitter.Severity.MEDIUM,
                    ctx.routingContext().get(RateLimitAndAbuseFilter.CTX_REMOTE_IP),
                    ctx.routingContext().get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                    "PROPFIND",
                    ctx.path().value(),
                    "Rejected PROPFIND Depth: infinity (RFC 4918 propfind-finite-depth)"
            );
            throw DavException.forbidden("PROPFIND Depth: infinity is disabled for security", "propfind-finite-depth");
        }

        DavNode root = ctx.repository().find(ctx.principal(), ctx.path())
                .orElseThrow(() -> DavException.notFound("Resource not found: " + ctx.path()));

        int maxEntries = Math.max(10, ctx.config().security().maxPropfindEntries());
        List<PropfindEntry> entries = new ArrayList<>();
        collectEntries(ctx, root, request, depth, 0, maxEntries, entries);

        String xml = MultiStatusWriter.writePropfind(entries);
        ctx.sendXml(207, xml);
    }

    private void collectEntries(
            DavContext ctx,
            DavNode node,
            PropfindRequest request,
            int maxDepth,
            int currentDepth,
            int maxEntries,
            List<PropfindEntry> entries
    ) {
        if (entries.size() >= maxEntries) {
            alertEmitter.emit(
                    SecurityAlertEmitter.AlertType.PROPFIND_LIMIT_EXCEEDED,
                    SecurityAlertEmitter.Severity.MEDIUM,
                    ctx.routingContext().get(RateLimitAndAbuseFilter.CTX_REMOTE_IP),
                    ctx.routingContext().get(WebDavAuthFilter.CTX_PRINCIPAL_NAME),
                    "PROPFIND",
                    ctx.path().value(),
                    "PROPFIND exceeded maxPropfindEntries=" + maxEntries
            );
            throw DavException.forbidden("PROPFIND result exceeds maximum entry limit (" + maxEntries + ")", "propfind-finite-depth");
        }
        entries.add(new PropfindEntry(node, propertyResolver.resolve(node, request)));

        if (!node.isCollection()) {
            return;
        }
        int effectiveMax = Math.min(maxDepth, MAX_INFINITY_DEPTH);
        if (currentDepth >= effectiveMax) {
            return;
        }

        for (DavNode child : ctx.repository().listChildren(ctx.principal(), node.path())) {
            collectEntries(ctx, child, request, maxDepth, currentDepth + 1, maxEntries, entries);
        }
    }
}
