package nl.ecm.gateway.backend.filenet;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import com.filenet.api.collection.VersionableSet;
import com.filenet.api.constants.AutoClassify;
import com.filenet.api.constants.CheckinType;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.constants.ReservationType;
import com.filenet.api.constants.VersionStatus;
import com.filenet.api.core.Document;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.core.VersionSeries;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavVersion;

/**
 * Encapsulates FileNet P8 {@code VersionSeries} operations: checkout, in-place Reservation updates,
 * checkin (major/minor), uncheckout, minor-to-major {@code promoteVersion()}, and version-tree listing.
 */
public class FileNetVersionOperations {

    private final FileNetNodeMapper mapper;

    public FileNetVersionOperations(FileNetNodeMapper mapper) {
        this.mapper = mapper;
    }

    public DavDocument checkout(DavPath documentPath, Document doc) {
        if (!Boolean.TRUE.equals(doc.get_IsReserved())) {
            doc.checkout(ReservationType.EXCLUSIVE, null, null, null);
            doc.save(RefreshMode.REFRESH);
        }
        Document reservation = (Document) doc.get_Reservation();
        return mapper.toDocument(documentPath, documentPath.name(), reservation != null ? reservation : doc);
    }

    public DavDocument updateReservationContent(
            DavPath documentPath,
            Document doc,
            InputStream content,
            long contentLength,
            String mimeType
    ) {
        Document reservation;
        if (Boolean.TRUE.equals(doc.get_IsReserved())) {
            reservation = (Document) doc.get_Reservation();
        } else {
            doc.checkout(ReservationType.EXCLUSIVE, null, null, null);
            doc.save(RefreshMode.REFRESH);
            reservation = (Document) doc.get_Reservation();
        }
        if (reservation == null) {
            throw DavException.conflict("Reservation is not accessible for document: " + documentPath);
        }
        if (content != null && contentLength != 0) {
            mapper.attachContent(reservation, content, mimeType, documentPath.name());
        } else {
            mapper.attachContent(reservation, new ByteArrayInputStream(new byte[0]), mimeType, documentPath.name());
        }
        reservation.save(RefreshMode.REFRESH);
        return mapper.toDocument(documentPath, documentPath.name(), reservation);
    }

    public DavDocument checkin(DavPath documentPath, Document doc, boolean majorVersion) {
        if (!Boolean.TRUE.equals(doc.get_IsReserved())) {
            throw DavException.conflict("Document is not checked out: " + documentPath);
        }
        Document reservation = (Document) doc.get_Reservation();
        if (reservation == null) {
            throw DavException.conflict("Reservation is not accessible for checkin: " + documentPath);
        }
        CheckinType type = majorVersion ? CheckinType.MAJOR_VERSION : CheckinType.MINOR_VERSION;
        reservation.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, type);
        reservation.save(RefreshMode.REFRESH);
        return mapper.toDocument(documentPath, documentPath.name(), reservation);
    }

    public DavDocument uncheckout(DavPath documentPath, Document doc) {
        if (!Boolean.TRUE.equals(doc.get_IsReserved())) {
            throw DavException.conflict("Document is not checked out: " + documentPath);
        }
        Document reservation = (Document) doc.get_Reservation();
        if (reservation == null) {
            throw DavException.conflict("Reservation is not accessible for uncheckout: " + documentPath);
        }
        reservation.delete();
        reservation.save(RefreshMode.NO_REFRESH);
        doc.refresh();
        return mapper.toDocument(documentPath, documentPath.name(), doc);
    }

    public DavDocument promoteVersion(ObjectStore os, DavPath documentPath, Document doc) {
        Document current = mapper.resolveCurrentVersion(os, doc);
        if (current.get_VersionStatus() == VersionStatus.IN_PROCESS) {
            current.promoteVersion();
            current.save(RefreshMode.REFRESH);
        }
        return mapper.toDocument(documentPath, documentPath.name(), current);
    }

    public List<DavVersion> listVersions(Document doc) {
        VersionSeries vs = doc.get_VersionSeries();
        VersionableSet versions = vs.get_Versions();
        List<DavVersion> list = new ArrayList<>();
        Iterator<?> it = versions.iterator();
        while (it.hasNext()) {
            Document v = (Document) it.next();
            int major = v.get_MajorVersionNumber() != null ? v.get_MajorVersionNumber() : 0;
            int minor = v.get_MinorVersionNumber() != null ? v.get_MinorVersionNumber() : 0;
            boolean isReservation = v.get_VersionStatus() == VersionStatus.RESERVATION;
            String label = isReservation ? "Reservation" : major + "." + minor;
            long size = v.get_ContentSize() != null ? v.get_ContentSize().longValue() : 0L;
            list.add(new DavVersion(
                    String.valueOf(v.get_Id()),
                    label,
                    major,
                    minor,
                    mapper.toInstant(v.get_DateCreated()),
                    mapper.safeString(v.get_Creator(), "filenet"),
                    size,
                    mapper.safeString(v.get_MimeType(), "application/octet-stream"),
                    Boolean.TRUE.equals(v.get_IsCurrentVersion()),
                    isReservation
            ));
        }
        return list;
    }
}
