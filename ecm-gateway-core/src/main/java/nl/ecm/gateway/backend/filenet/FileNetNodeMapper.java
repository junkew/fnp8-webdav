package nl.ecm.gateway.backend.filenet;

import java.io.InputStream;
import java.time.Instant;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

import com.filenet.api.collection.ContentElementList;
import com.filenet.api.constants.PropertyState;
import com.filenet.api.core.ContentTransfer;
import com.filenet.api.core.Document;
import com.filenet.api.core.Factory;
import com.filenet.api.core.Folder;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.property.Properties;
import com.filenet.api.property.Property;
import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;

/**
 * Pure mapper translating FileNet P8 CE API {@link Folder} and {@link Document} objects into
 * backend-agnostic gateway domain nodes, ETags, content transfers, and scalar properties.
 */
@ApplicationScoped
public class FileNetNodeMapper {

    public static final String FILENET_NAMESPACE = "urn:filenet:p8:props";

    private static final Set<String> SYSTEM_SKIP_PROPS = Set.of(
            "Id", "Name", "DateCreated", "DateLastModified", "ContentSize",
            "MimeType", "MajorVersionNumber", "MinorVersionNumber", "IsReserved",
            "IsCurrentVersion", "VersionSeries", "ContentElements", "Permissions",
            "ClassDescription", "StorageArea", "StoragePolicy", "StorageLocation",
            "SecurityPolicy", "SecurityFolder", "ReplicationGroup", "ExternalReplicaIdentities",
            "IndexationId", "CompoundDocumentState", "ContentElementsPresent",
            "ContentRetentionDate", "CurrentState", "DateCheckedIn", "DateContentLastAccessed",
            "IsFrozenVersion", "IsInExceptionState", "IsVersioningEnabled", "LockOwner",
            "LockTimeout", "LockToken", "ReservationType", "VersionStatus",
            "ActiveMarkings", "ClassificationStatus", "ComponentBindingLabel",
            "EntryTemplateId", "EntryTemplateLaunchedWorkflowNumber", "EntryTemplateObjectStoreName",
            "IgnoreRedirect", "InheritParentPermissions", "PathName", "FolderName"
    );

    public DavCollection toCollection(DavPath path, Folder folder) {
        String id = String.valueOf(folder.get_Id());
        Properties props = folder.getProperties();
        Date modifiedDate = isPresent(props, "DateLastModified") ? folder.get_DateLastModified() : null;
        Date createdDate = isPresent(props, "DateCreated") ? folder.get_DateCreated() : modifiedDate;
        Instant created = toInstant(createdDate);
        Instant modified = modifiedDate != null ? toInstant(modifiedDate) : created;
        String folderName = isPresent(props, "FolderName") ? folder.get_FolderName() : null;
        String display = path.isRoot() ? "/" : safeString(folderName, path.name());
        String etag = "\"" + id + "-" + modified.toEpochMilli() + "\"";
        return new DavCollection(path, id, display, created, modified, etag, extractScalarProps(props));
    }

    public DavDocument toDocument(DavPath path, String containmentName, Document doc) {
        String id = String.valueOf(doc.get_Id());
        Properties props = doc.getProperties();
        Date modifiedDate = isPresent(props, "DateLastModified") ? doc.get_DateLastModified() : null;
        Date createdDate = isPresent(props, "DateCreated") ? doc.get_DateCreated() : modifiedDate;
        Instant created = toInstant(createdDate);
        Instant modified = toInstant(modifiedDate);
        Double contentSize = isPresent(props, "ContentSize") ? doc.get_ContentSize() : null;
        long size = contentSize != null ? contentSize.longValue() : 0L;
        String mime = safeString(isPresent(props, "MimeType") ? doc.get_MimeType() : null, "application/octet-stream");
        Integer majObj = isPresent(props, "MajorVersionNumber") ? doc.get_MajorVersionNumber() : null;
        Integer minObj = isPresent(props, "MinorVersionNumber") ? doc.get_MinorVersionNumber() : null;
        int major = majObj != null ? majObj : 1;
        int minor = minObj != null ? minObj : 0;
        boolean reserved = isPresent(props, "IsReserved") && Boolean.TRUE.equals(doc.get_IsReserved());
        return new DavDocument(
                path,
                id,
                containmentName,
                mime,
                size,
                created,
                modified,
                buildDocumentEtag(id, major, minor, size),
                major + "." + minor,
                reserved,
                extractScalarProps(props)
        );
    }

    private static boolean isPresent(Properties props, String name) {
        return props != null && props.isPropertyPresent(name);
    }

    private String buildDocumentEtag(String id, int major, int minor, long size) {
        return "\"" + id + "-" + major + "." + minor + "-" + size + "\"";
    }

    /**
     * Resolves a Dynamic RCR head (which points to the latest Released Major version) to the
     * actual {@code CurrentVersion} when newer In-Process Minor versions exist.
     */
    public Document resolveCurrentVersion(ObjectStore os, Document doc) {
        if (Boolean.TRUE.equals(doc.get_IsCurrentVersion())) {
            return doc;
        }
        Document current = (Document) doc.get_CurrentVersion();
        if (current == null) {
            return doc;
        }
        // Avoid an extra SOAP round-trip when CurrentVersion was already hydrated by PropertyFilter
        try {
            Properties props = current.getProperties();
            if (props != null && props.isPropertyPresent("ContentSize")
                    && props.isPropertyPresent("MajorVersionNumber")
                    && props.isPropertyPresent("DateLastModified")) {
                return current;
            }
        } catch (Exception ignored) {
        }
        return Factory.Document.fetchInstance(os, current.get_Id(), null);
    }

    public Document resolveReadableDocument(Document doc) {
        if (Boolean.TRUE.equals(doc.get_IsReserved())) {
            try {
                Document res = (Document) doc.get_Reservation();
                if (res != null && findFirstContentTransfer(res) != null) {
                    return res;
                }
            } catch (Exception ignore) {
            }
        }
        return doc;
    }

    public ContentTransfer findFirstContentTransfer(Document doc) {
        ContentElementList elements = doc.get_ContentElements();
        if (elements == null || elements.isEmpty()) {
            return null;
        }
        Iterator<?> it = elements.iterator();
        while (it.hasNext()) {
            Object el = it.next();
            if (el instanceof ContentTransfer ct) {
                return ct;
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    public void attachContent(Document doc, InputStream stream, String mimeType, String fileName) {
        ContentElementList cel = Factory.ContentElement.createList();
        ContentTransfer ct = Factory.ContentTransfer.createInstance();
        ct.setCaptureSource(stream);
        ct.set_ContentType(mimeType);
        ct.set_RetrievalName(fileName);
        cel.add(ct);
        doc.set_ContentElements(cel);
        doc.set_MimeType(mimeType);
    }

    public String buildDocumentEtag(Document doc) {
        int major = doc.get_MajorVersionNumber() != null ? doc.get_MajorVersionNumber() : 0;
        int minor = doc.get_MinorVersionNumber() != null ? doc.get_MinorVersionNumber() : 0;
        long size = doc.get_ContentSize() != null ? doc.get_ContentSize().longValue() : 0L;
        return "\"" + doc.get_Id() + "-" + major + "." + minor + "-" + size + "\"";
    }

    public Instant toInstant(Date d) {
        return d == null ? Instant.EPOCH : d.toInstant();
    }

    public String safeString(String v, String fallback) {
        return (v == null || v.isBlank()) ? fallback : v;
    }

    private Map<DavPropertyName, String> extractScalarProps(Properties props) {
        Map<DavPropertyName, String> out = new LinkedHashMap<>();
        Iterator<?> it = props.iterator();
        while (it.hasNext()) {
            Property p = (Property) it.next();
            String name = p.getPropertyName();
            if (SYSTEM_SKIP_PROPS.contains(name)
                    || name.startsWith("Cm")
                    || name.startsWith("Clb")
                    || p.getState() != PropertyState.VALUE) {
                continue;
            }
            try {
                Object val = p.getObjectValue();
                if (val instanceof String || val instanceof Number || val instanceof Boolean || val instanceof Date) {
                    out.put(new DavPropertyName(FILENET_NAMESPACE, name), String.valueOf(val));
                }
            } catch (Exception ignore) {
            }
        }
        return out;
    }
}
