package nl.ecm.gateway.protocol.webdav.rfc3253;

import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DavVersionRepository;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.protocol.webdav.DavCapabilityProvider;

/**
 * Advertises RFC 3253 DeltaV {@code version-control} compliance when the active backend supports versioning.
 */
@ApplicationScoped
public class Rfc3253CapabilityProvider implements DavCapabilityProvider {

    @Override
    public Set<String> capabilities(DavRepository repository) {
        boolean versioned = (repository instanceof FilteringDavRepository f)
                ? f.supportsVersioning()
                : repository instanceof DavVersionRepository;
        return versioned ? Set.of("version-control") : Set.of();
    }
}
