package nl.ecm.gateway.core.port;

import java.util.List;
import java.util.Map;

import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Extension Port for automatic metadata enrichment on newly created ECM folders and documents
 * (e.g. inheriting {@code ZaakNummer} from ancestor folders, extracting Office/PDF properties,
 * or mapping SharePoint intake attributes).
 */
public interface MetadataEnricher {

    /**
     * Computes additional metadata properties to persist on a newly created node.
     *
     * @param ancestors ancestor folders ordered from immediate parent up to root.
     */
    Map<DavPropertyName, String> enrichNewNode(
            GatewayPrincipal principal,
            DavPath nodePath,
            boolean isCollection,
            List<DavCollection> ancestors
    );
}
