package nl.fnp8.webdav.spi;

import java.io.InputStream;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Core backend-agnostic Storage Port for WebDAV (RFC 4918).
 *
 * <p>Backends may additionally implement optional capability ports such as
 * {@link DavVersionRepository} (RFC 3253 DeltaV) and future RFC 5323 / RFC 3744 / RFC 5842 ports.
 */
public interface DavRepository {

    String backendName();

    boolean isReadOnly();

    VersioningPolicy versioningPolicy();

    Optional<DavNode> find(DavPrincipal principal, DavPath path);

    List<DavNode> listChildren(DavPrincipal principal, DavPath collectionPath);

    DavContentStream openContent(DavPrincipal principal, DavPath documentPath);

    /**
     * Creates or updates a document at {@code documentPath}.
     *
     * @param heldLockToken optional active lock token submitted by the client (used under {@link VersioningPolicy#LOCK_BASED})
     */
    DavDocument putDocument(
            DavPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType,
            String heldLockToken
    );

    DavCollection createCollection(DavPrincipal principal, DavPath collectionPath);

    void delete(DavPrincipal principal, DavPath path);

    void copy(DavPrincipal principal, DavPath source, DavPath destination, boolean overwrite);

    void move(DavPrincipal principal, DavPath source, DavPath destination, boolean overwrite);

    /**
     * Applies property SET / REMOVE operations and returns per-property HTTP status codes (e.g. 200, 403, 409).
     */
    Map<DavPropertyName, Integer> updateProperties(
            DavPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    );
}
