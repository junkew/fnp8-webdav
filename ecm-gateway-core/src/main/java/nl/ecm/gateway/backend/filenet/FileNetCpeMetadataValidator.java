package nl.ecm.gateway.backend.filenet;

import java.util.Iterator;
import java.util.Map;

import com.filenet.api.collection.AccessPermissionList;
import com.filenet.api.constants.AccessRight;
import com.filenet.api.core.Document;
import com.filenet.api.core.Folder;
import com.filenet.api.core.IndependentObject;
import com.filenet.api.security.AccessPermission;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.DocumentMetadataValidator;

/**
 * Native IBM FileNet P8 CPE CE API ({@code Jace.jar} / WSI) implementation of
 * {@link DocumentMetadataValidator}.
 *
 * <p>Requires zero external Content Services GraphQL deployment — works on every FileNet P8
 * installation and returns full document/folder metadata, custom properties, ACL entries
 * ({@code get_Permissions()}), and effective user access rights ({@code getAccessAllowed()}).
 */
@ApplicationScoped
public class FileNetCpeMetadataValidator implements DocumentMetadataValidator {

    @Inject
    FileNetExecutionBridge bridge;

    @Inject
    FileNetDavRepository fileNetRepo;

    @Inject
    FileNetNodeMapper mapper;

    @Override
    public String backendName() {
        return "filenet";
    }

    @Override
    public JsonObject validateDocument(GatewayPrincipal principal, DavPath path) {
        String objectStore = bridge.environmentConfig().objectStoreName();
        JsonObject result = new JsonObject()
                .put("backend", backendName())
                .put("source", "CPE-CE-API")
                .put("objectStore", objectStore)
                .put("path", path.value());

        try {
            return bridge.execute(principal, os -> {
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
                            .put("dateLastModified", mapped.lastModifiedAt().toString())
                            .put("effectiveAccess", buildEffectiveAccess(doc.getAccessAllowed()))
                            .put("permissions", buildPermissionsArray(doc.get_Permissions()))
                            .put("customProperties", toJsonProps(mapped.customProperties()));
                } else if (obj instanceof Folder folder) {
                    DavCollection mapped = mapper.toCollection(path, folder);
                    result.put("objectType", "Folder")
                            .put("id", mapped.id())
                            .put("className", folder.getClassName())
                            .put("name", folder.get_FolderName())
                            .put("creator", folder.get_Creator())
                            .put("lastModifier", folder.get_LastModifier())
                            .put("dateCreated", mapped.createdAt().toString())
                            .put("dateLastModified", mapped.lastModifiedAt().toString())
                            .put("effectiveAccess", buildEffectiveAccess(folder.getAccessAllowed()))
                            .put("permissions", buildPermissionsArray(folder.get_Permissions()))
                            .put("customProperties", toJsonProps(mapped.customProperties()));
                }
                return result;
            });
        } catch (Exception e) {
            result.put("error", e.getMessage());
            return result;
        }
    }

    private static JsonObject buildEffectiveAccess(Integer maskObj) {
        int mask = maskObj == null ? 0 : maskObj;
        return new JsonObject()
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

    private static JsonArray buildPermissionsArray(AccessPermissionList list) {
        JsonArray arr = new JsonArray();
        if (list == null) {
            return arr;
        }
        Iterator<?> it = list.iterator();
        while (it.hasNext()) {
            Object item = it.next();
            if (item instanceof AccessPermission perm) {
                arr.add(new JsonObject()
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

    private static JsonObject toJsonProps(Map<DavPropertyName, String> props) {
        JsonObject obj = new JsonObject();
        if (props != null) {
            for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
                obj.put(e.getKey().localName(), e.getValue());
            }
        }
        return obj;
    }
}
