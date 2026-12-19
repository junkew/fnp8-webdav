package nl.ecm.gateway.core.port;

import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Optional backend capability port for inspecting native ECM document/folder metadata,
 * ACL permissions, and effective user access rights (for example, IBM FileNet P8 CPE CE API
 * {@code get_Permissions()} and {@code getAccessAllowed()}).
 */
public interface DocumentMetadataValidator {

    /**
     * Returns the backend name this validator applies to (e.g. {@code filenet}).
     */
    String backendName();

    JsonObject validateDocument(GatewayPrincipal principal, DavPath documentPath);
}
