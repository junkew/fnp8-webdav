package nl.ecm.gateway.protocol.webdav.props;

import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;

/**
 * SPI for exposing WebDAV live or dead properties in {@code PROPFIND}.
 *
 * <p>Implement this interface as a CDI {@code @ApplicationScoped} bean to contribute properties for
 * additional RFCs (e.g. RFC 4331 Quota, RFC 3744 ACL, RFC 3253 DeltaV, or custom FileNet namespaces).
 */
public interface PropertyProvider {

    /**
     * Property names returned when a client sends {@code <D:allprop/>} or {@code <D:propname/>}.
     */
    Set<DavPropertyName> allPropNames(DavNode node);

    /**
     * Resolves a single requested property on {@code node}, or {@link Optional#empty()} if not owned by this provider.
     */
    Optional<DavPropertyValue> read(DavNode node, DavPropertyName name);
}
