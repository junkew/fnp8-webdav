package nl.fnp8.webdav.protocol.rfc3253;

import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import nl.fnp8.webdav.http.DavCapabilityProvider;
import nl.fnp8.webdav.spi.DavRepository;
import nl.fnp8.webdav.spi.DavVersionRepository;

/**
 * Advertises RFC 3253 DeltaV {@code version-control} compliance when the active backend supports versioning.
 */
@ApplicationScoped
public class Rfc3253CapabilityProvider implements DavCapabilityProvider {

    @Override
    public Set<String> capabilities(DavRepository repository) {
        if (repository instanceof DavVersionRepository) {
            return Set.of("version-control");
        }
        return Set.of();
    }
}
