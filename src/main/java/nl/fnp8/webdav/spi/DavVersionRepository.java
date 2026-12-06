package nl.fnp8.webdav.spi;

import java.io.InputStream;
import java.util.List;

/**
 * Optional backend capability port for RFC 3253 DeltaV versioning and FileNet checkout/checkin workflows.
 */
public interface DavVersionRepository {

    /**
     * Checks out the document (creates a FileNet Reservation).
     */
    DavDocument checkout(DavPrincipal principal, DavPath documentPath);

    /**
     * Checks out the document if not already checked out, and updates the Reservation content in place
     * without checking in a new version (used by WOPI 5-minute throttled AutoSave checkpoints).
     */
    DavDocument updateReservationContent(
            DavPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    );

    /**
     * Checks in the current Reservation as a new major or minor version.
     */
    DavDocument checkin(DavPrincipal principal, DavPath documentPath, boolean majorVersion);

    /**
     * Cancels the active Reservation without creating a new version.
     */
    DavDocument uncheckout(DavPrincipal principal, DavPath documentPath);

    /**
     * Promotes the current Minor ({@code IN_PROCESS}) version to a Major ({@code RELEASED}) version.
     * No-op if the current version is already a Major version.
     */
    DavDocument promoteVersion(DavPrincipal principal, DavPath documentPath);

    /**
     * Lists all versions in the document's version series (oldest to newest) for RFC 3253 {@code DAV:version-tree}.
     */
    List<DavVersion> listVersions(DavPrincipal principal, DavPath documentPath);
}
