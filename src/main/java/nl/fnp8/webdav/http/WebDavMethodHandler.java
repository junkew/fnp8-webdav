package nl.fnp8.webdav.http;

import io.vertx.core.http.HttpMethod;

/**
 * SPI for WebDAV HTTP method handlers.
 *
 * <p>Implement this interface as a CDI {@code @ApplicationScoped} bean to add new WebDAV RFC methods
 * (e.g. RFC 3253 {@code REPORT}/{@code CHECKOUT}, RFC 5323 {@code SEARCH}, RFC 3744 {@code ACL},
 * RFC 5842 {@code BIND}). {@link WebDavMethodRegistry} automatically discovers it, registers it on
 * the Vert.x {@code Router}, and advertises it in the {@code OPTIONS} {@code Allow} header.
 */
public interface WebDavMethodHandler {

    /**
     * HTTP/WebDAV method handled by this bean (e.g. {@code HttpMethod.PROPFIND} or {@code HttpMethod.valueOf("REPORT")}).
     */
    HttpMethod method();

    /**
     * Whether this operation mutates repository state (automatically blocked with 403 when backend is read-only).
     */
    boolean isWriteOperation();

    /**
     * Whether this method streams potentially large binary request bodies (e.g. {@code PUT}).
     * When {@code true}, {@link VertxRouterRegistrar} streams the request body to a temp file before invoking the handler.
     */
    default boolean streamsRequestBody() {
        return false;
    }

    /**
     * Executes on a Java Virtual Thread (off the Vert.x event loop), safe for blocking FileNet JACE I/O.
     */
    void handle(DavContext ctx) throws Exception;
}
