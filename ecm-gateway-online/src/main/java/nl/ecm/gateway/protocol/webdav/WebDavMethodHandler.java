package nl.ecm.gateway.protocol.webdav;

import io.vertx.core.http.HttpMethod;

/**
 * SPI for RFC-based WebDAV HTTP method handlers (Command Pattern).
 *
 * <p>Every {@code @ApplicationScoped} CDI bean implementing this interface is automatically discovered
 * by {@link WebDavMethodRegistry}, mounted onto the Vert.x {@code Router}, and advertised in {@code OPTIONS}.
 */
public interface WebDavMethodHandler {

    HttpMethod method();

    boolean isWriteOperation();

    default boolean streamsRequestBody() {
        return false;
    }

    void handle(DavContext ctx) throws Exception;
}
