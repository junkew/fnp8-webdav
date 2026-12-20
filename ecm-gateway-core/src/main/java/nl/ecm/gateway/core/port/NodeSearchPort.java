package nl.ecm.gateway.core.port;

import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchResult;

/**
 * Optional backend-native server-side search port (e.g. IBM FileNet P8 CPE {@code SearchSQL} /
 * Content Search Services) executing a query in a single roundtrip instead of recursive client crawls.
 */
public interface NodeSearchPort {

    String backendName();

    SearchResult search(
            GatewayPrincipal principal,
            DavPath basePath,
            String query,
            String typeFilter,
            int limit
    );
}
