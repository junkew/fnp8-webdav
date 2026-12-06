package nl.fnp8.webdav.protocol.rfc4918;

import java.util.LinkedHashSet;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import nl.fnp8.webdav.http.DavCapabilityProvider;
import nl.fnp8.webdav.spi.DavRepository;

/**
 * Advertises RFC 4918 Class 1 (and Class 2 locking when writable) in {@code OPTIONS} {@code DAV} header.
 */
@ApplicationScoped
public class Rfc4918CapabilityProvider implements DavCapabilityProvider {

    @Override
    public Set<String> capabilities(DavRepository repository) {
        Set<String> caps = new LinkedHashSet<>();
        caps.add("1");
        if (!repository.isReadOnly()) {
            caps.add("2");
        }
        return caps;
    }
}
