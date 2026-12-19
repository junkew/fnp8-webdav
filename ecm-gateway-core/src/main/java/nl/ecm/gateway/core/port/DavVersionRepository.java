package nl.ecm.gateway.core.port;

import java.io.InputStream;
import java.util.List;

import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Optional backend capability port for RFC 3253 DeltaV versioning, FileNet/OpenText checkout-checkin,
 * and WOPI throttled Reservation checkpoints.
 */
public interface DavVersionRepository {

    DavDocument checkout(GatewayPrincipal principal, DavPath documentPath);

    DavDocument updateReservationContent(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    );

    DavDocument checkin(GatewayPrincipal principal, DavPath documentPath, boolean majorVersion);

    DavDocument uncheckout(GatewayPrincipal principal, DavPath documentPath);

    DavDocument promoteVersion(GatewayPrincipal principal, DavPath documentPath);

    List<DavVersion> listVersions(GatewayPrincipal principal, DavPath documentPath);
}
