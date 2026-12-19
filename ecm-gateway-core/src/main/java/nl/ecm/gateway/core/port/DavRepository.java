package nl.ecm.gateway.core.port;

import java.io.InputStream;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;

/**
 * Primary Hexagonal Storage Port for ECM backends (IBM FileNet P8, Local Filesystem sandbox,
 * In-Memory test backend, and future adapters such as OpenText Content Server / Extended ECM).
 *
 * <p>Implementations are discovered automatically as CDI beans by {@code RepositoryRegistry}.
 */
public interface DavRepository {

    /**
     * Canonical backend identifier (e.g. {@code filenet}, {@code filesystem}, {@code memory}, {@code opentext}).
     */
    String backendName();

    /**
     * Optional aliases accepted in {@code gateway.backend} (e.g. {@code p8} for {@code filenet}).
     */
    default Set<String> aliases() {
        return Set.of();
    }

    boolean isReadOnly();

    VersioningPolicy versioningPolicy();

    Optional<DavNode> find(GatewayPrincipal principal, DavPath path);

    List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath);

    DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath);

    DavDocument putDocument(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType,
            String heldLockToken
    );

    DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath);

    void delete(GatewayPrincipal principal, DavPath path);

    void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite);

    void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite);

    Map<DavPropertyName, Integer> updateProperties(
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    );
}
