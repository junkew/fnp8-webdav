package nl.ecm.gateway.backend.filenet;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.filenet.api.collection.AccessPermissionList;
import com.filenet.api.constants.AccessType;
import com.filenet.api.constants.PermissionSource;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.core.Document;
import com.filenet.api.core.Factory;
import com.filenet.api.core.Folder;
import com.filenet.api.core.IndependentObject;
import com.filenet.api.security.AccessPermission;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;

/**
 * Native IBM FileNet P8 5.7 CPE ACL adapter translating Gateway RBAC {@link NodeAcl} assignments
 * into native {@link AccessPermission} entries (ALLOW/DENY, {@code AccessRight} bitmask, and
 * {@code InheritableDepth}) via {@code Jace.jar}.
 */
@ApplicationScoped
public class FileNetAclAdapter implements NativeAclSyncPort {

    @Inject
    FileNetExecutionBridge bridge;

    @Inject
    FileNetDavRepository fileNetRepo;

    @Override
    public String backendName() {
        return "filenet";
    }

    @Override
    public JsonObject inspectNativeAcl(GatewayPrincipal principal, DavPath path) {
        return bridge.execute(principal, os -> {
            IndependentObject obj = fileNetRepo.resolveFolderOrDocumentOrThrow(os, path);
            AccessPermissionList perms = extractPermissions(obj);
            return new JsonObject()
                    .put("backend", backendName())
                    .put("path", path.value())
                    .put("objectType", obj instanceof Folder ? "Folder" : "Document")
                    .put("permissions", serializePermissions(perms));
        });
    }

    @Override
    @SuppressWarnings("unchecked")
    public JsonObject syncToNativeAcl(
            GatewayPrincipal principal,
            DavPath path,
            NodeAcl nodeAcl,
            List<RoleDefinition> roleCatalog
    ) {
        Map<String, RoleDefinition> rolesById = new LinkedHashMap<>();
        for (RoleDefinition r : roleCatalog) {
            rolesById.put(r.roleId(), r);
        }

        return bridge.execute(principal, os -> {
            IndependentObject obj = fileNetRepo.resolveFolderOrDocumentOrThrow(os, path);
            boolean isFolder = obj instanceof Folder;
            AccessPermissionList existing = extractPermissions(obj);
            AccessPermissionList updated = Factory.AccessPermission.createList();

            // Preserve inherited/system permissions unless inheritance is explicitly broken
            if (existing != null && nodeAcl.inheritFromParent()) {
                Iterator<?> it = existing.iterator();
                while (it.hasNext()) {
                    Object item = it.next();
                    if (item instanceof AccessPermission perm
                            && perm.get_PermissionSource() != PermissionSource.SOURCE_DIRECT) {
                        updated.add(perm);
                    }
                }
            }

            int syncedAllow = 0;
            int syncedDeny = 0;
            for (AclAssignment assignment : nodeAcl.localAssignments()) {
                RoleDefinition role = rolesById.get(assignment.roleId());
                int allowMask = role == null ? 0 : role.toFileNetAccessMask(isFolder);
                for (EcmCapability extra : assignment.extraAllow()) {
                    allowMask |= extra.fileNetAccessMask();
                }
                if (allowMask != 0) {
                    AccessPermission allowPerm = Factory.AccessPermission.createInstance();
                    allowPerm.set_GranteeName(assignment.grantee());
                    allowPerm.set_AccessType(AccessType.ALLOW);
                    allowPerm.set_AccessMask(allowMask);
                    // Functional admin on folders gets depth=0 so document content stays unreadable
                    int depth = isFolder && role != null && role.hasDocumentContentAccess() ? -1 : 0;
                    allowPerm.set_InheritableDepth(depth);
                    updated.add(allowPerm);
                    syncedAllow++;
                }

                int denyMask = 0;
                for (EcmCapability denied : assignment.explicitDeny()) {
                    denyMask |= denied.fileNetAccessMask();
                }
                if (denyMask != 0) {
                    AccessPermission denyPerm = Factory.AccessPermission.createInstance();
                    denyPerm.set_GranteeName(assignment.grantee());
                    denyPerm.set_AccessType(AccessType.DENY);
                    denyPerm.set_AccessMask(denyMask);
                    denyPerm.set_InheritableDepth(isFolder ? -1 : 0);
                    updated.add(denyPerm);
                    syncedDeny++;
                }
            }

            if (obj instanceof Folder folder) {
                folder.set_Permissions(updated);
                folder.save(RefreshMode.REFRESH);
            } else if (obj instanceof Document doc) {
                doc.set_Permissions(updated);
                doc.save(RefreshMode.REFRESH);
            }

            return new JsonObject()
                    .put("ok", true)
                    .put("backend", backendName())
                    .put("path", path.value())
                    .put("syncedAllowEntries", syncedAllow)
                    .put("syncedDenyEntries", syncedDeny);
        });
    }

    private static AccessPermissionList extractPermissions(IndependentObject obj) {
        if (obj instanceof Folder folder) {
            return folder.get_Permissions();
        }
        if (obj instanceof Document doc) {
            return doc.get_Permissions();
        }
        return null;
    }

    private static JsonArray serializePermissions(AccessPermissionList list) {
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
}
