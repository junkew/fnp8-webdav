package nl.fnp8.webdav.protocol.rfc4918;

import java.util.ArrayList;
import java.util.List;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.http.WebDavMethodHandler;
import nl.fnp8.webdav.protocol.props.PropertyResolver;
import nl.fnp8.webdav.protocol.xml.MultiStatusWriter;
import nl.fnp8.webdav.protocol.xml.MultiStatusWriter.PropfindEntry;
import nl.fnp8.webdav.protocol.xml.PropfindRequest;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavNode;

/**
 * RFC 4918 §9.1 {@code PROPFIND} supporting {@code Depth: 0}, {@code 1}, and bounded {@code infinity}.
 */
@ApplicationScoped
public class PropfindHandler implements WebDavMethodHandler {

    private static final int MAX_INFINITY_DEPTH = 4;

    @Inject
    PropertyResolver propertyResolver;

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

        DavNode root = ctx.repository().find(ctx.principal(), ctx.path())
                .orElseThrow(() -> DavException.notFound("Resource not found: " + ctx.path()));

        List<PropfindEntry> entries = new ArrayList<>();
        collectEntries(ctx, root, request, depth, 0, entries);

        String xml = MultiStatusWriter.writePropfind(entries);
        ctx.sendXml(207, xml);
    }

    private void collectEntries(
            DavContext ctx,
            DavNode node,
            PropfindRequest request,
            int maxDepth,
            int currentDepth,
            List<PropfindEntry> entries
    ) {
        entries.add(new PropfindEntry(node, propertyResolver.resolve(node, request)));

        if (!node.isCollection()) {
            return;
        }
        int effectiveMax = Math.min(maxDepth, MAX_INFINITY_DEPTH);
        if (currentDepth >= effectiveMax) {
            return;
        }

        for (DavNode child : ctx.repository().listChildren(ctx.principal(), node.path())) {
            collectEntries(ctx, child, request, maxDepth, currentDepth + 1, entries);
        }
    }
}
