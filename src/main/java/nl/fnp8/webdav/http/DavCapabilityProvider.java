package nl.fnp8.webdav.http;

import java.util.Set;

import nl.fnp8.webdav.spi.DavRepository;

/**
 * SPI for advertising RFC compliance tokens in the {@code DAV} response header of {@code OPTIONS}.
 *
 * <p>Examples: {@code "1"}, {@code "2"}, {@code "version-control"}, {@code "access-control"}, {@code "bind"}.
 */
public interface DavCapabilityProvider {

    Set<String> capabilities(DavRepository repository);
}
