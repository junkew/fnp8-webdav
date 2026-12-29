package nl.ecm.gateway.backend.filenet;

import java.util.Iterator;
import java.util.Map;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.filenet.api.collection.AccessPermissionList;
import com.filenet.api.constants.AccessRight;
import com.filenet.api.core.Document;
import com.filenet.api.core.Folder;
import com.filenet.api.core.IndependentObject;
import com.filenet.api.security.AccessPermission;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.json.CoreJson;
import nl.ecm.gateway.core.port.DocumentMetadataValidator;

/**
 * Native IBM FileNet P8 CPE CE API ({@code Jace.jar} / WSI) implementation of
 * {@link DocumentMetadataValidator}.
 *
 * <p>Requires zero external Content Services GraphQL deployment — works on every FileNet P8
 * installation and returns full document/folder metadata, custom properties, ACL entries
 * ({@code get_Permissions()}), and effective user access rights ({@code getAccessAllowed()}).
 */
public class FileNetCpeMetadataValidator implements DocumentMetadataValidator {

    private final FNClient fnClient;
    private final FileNetDavRepository fileNetRepo;
    private final FileNetNodeMapper mapper;

    public FileNetCpeMetadataValidator(
            FNClient fnClient,
            FileNetDavRepository fileNetRepo,
            FileNetNodeMapper mapper
    ) {
        this.fnClient = fnClient;
        this.fileNetRepo = fileNetRepo;
        this.mapper = mapper;
    }

    @Override
    public String backendName() {
        return "filenet";
    }

    @Override
    public ObjectNode validateDocument(GatewayPrincipal principal, DavPath path) {
        String objectStore = fnClient.environmentConfig().objectStoreName();
        ObjectNode result = CoreJson.objectNode()
                .put("backend", backendName())
                .put("source", "CPE-CE-API")
                .put("objectStore", objectStore)
                .put("path", path.value());

        try {
            return fnClient.execute(principal, os -> {
                IndependentObject obj = fileNetRepo.resolveFolderOrDocumentOrThrow(os, path);
                if (obj instanceof Document doc) {
                    DavDocument mapped = mapper.toDocument(path, path.name(), doc);
                    result.put("objectType", "Document")
                            .put("id", mapped.id())
                            .put("className", doc.getClassName())
                            .put("name", doc.get_Name())
                            .put("mimeType", mapped.contentType())
                            .put("contentSize", mapped.contentLength())
                            .put("majorVersionNumber", doc.get_MajorVersionNumber())
                            .put("minorVersionNumber", doc.get_MinorVersionNumber())
                            .put("versionStatus", String.valueOf(doc.get_VersionStatus()))
                            .put("isReserved", Boolean.TRUE.equals(doc.get_IsReserved()))
                            .put("creator", doc.get_Creator())
                            .put("lastModifier", doc.get_LastModifier())
                            .put("dateCreated", mapped.createdAt().toString())
                            .put("dateLastModified", mapped.lastModifiedAt().toString());
                    result.set("effectiveAccess", buildEffectiveAccess(doc.getAccessAllowed()));
                    result.set("permissions", buildPermissionsArray(doc.get_Permissions()));
                    result.set("customProperties", toJsonProps(mapped.customProperties()));
                } else if (obj instanceof Folder folder) {
                    DavCollection mapped = mapper.toCollection(path, folder);
                    result.put("objectType", "Folder")
                            .put("id", mapped.id())
                            .put("className", folder.getClassName())
                            .put("name", folder.get_FolderName())
                            .put("creator", folder.get_Creator())
                            .put("lastModifier", folder.get_LastModifier())
                            .put("dateCreated", mapped.createdAt().toString())
                            .put("dateLastModified", mapped.lastModifiedAt().toString());
                    result.set("effectiveAccess", buildEffectiveAccess(folder.getAccessAllowed()));
                    result.set("permissions", buildPermissionsArray(folder.get_Permissions()));
                    result.set("customProperties", toJsonProps(mapped.customProperties()));
                }
                return result;
            });
        } catch (Exception e) {
            result.put("error", e.getMessage());
            return result;
        }
    }

    private static ObjectNode buildEffectiveAccess(Integer maskObj) {
        int mask = maskObj == null ? 0 : maskObj;
        return CoreJson.objectNode()
                .put("rawMask", mask)
                .put("canRead", (mask & AccessRight.READ_AS_INT) != 0)
                .put("canViewContent", (mask & AccessRight.VIEW_CONTENT_AS_INT) != 0)
                .put("canWrite", (mask & AccessRight.WRITE_AS_INT) != 0)
                .put("canMinorVersion", (mask & AccessRight.MINOR_VERSION_AS_INT) != 0)
                .put("canMajorVersion", (mask & AccessRight.MAJOR_VERSION_AS_INT) != 0)
                .put("canLink", (mask & AccessRight.LINK_AS_INT) != 0)
                .put("canUnlink", (mask & AccessRight.UNLINK_AS_INT) != 0)
                .put("canDelete", (mask & AccessRight.DELETE_AS_INT) != 0)
                .put("canReadAcl", (mask & AccessRight.READ_ACL_AS_INT) != 0)
                .put("canWriteAcl", (mask & AccessRight.WRITE_ACL_AS_INT) != 0);
    }

    private static ArrayNode buildPermissionsArray(AccessPermissionList list) {
        ArrayNode arr = CoreJson.arrayNode();
        if (list == null) {
            return arr;
        }
        Iterator<?> it = list.iterator();
        while (it.hasNext()) {
            Object item = it.next();
            if (item instanceof AccessPermission perm) {
                arr.add(CoreJson.objectNode()
                        .put("granteeName", perm.get_GranteeName())
                        .put("granteeType", String.valueOf(perm.get_GranteeType()))
                        .put("accessType", String.valueOf(perm.get_AccessType()))
                        .put("accessMask", perm.get_AccessMask())
                        .put("permissionSource", String.valueOf(perm.get_PermissionSource()))
                        .put("inheritableDepth", perm.get_InheritableDepth()));
            }
        }
        return arr;
    }

    private static ObjectNode toJsonProps(Map<DavPropertyName, String> props) {
        ObjectNode obj = CoreJson.objectNode();
        if (props != null) {
            for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
                obj.put(e.getKey().localName(), e.getValue());
            }
        }
        return obj;
    }
}
