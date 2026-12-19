package nl.ecm.gateway.protocol.webdav;

import java.util.Set;

import nl.ecm.gateway.core.port.DavRepository;

/**
 * SPI for contributing RFC compliance class tokens to the WebDAV {@code DAV:} response header.
 */
public interface DavCapabilityProvider {

    Set<String> capabilities(DavRepository repository);
}
