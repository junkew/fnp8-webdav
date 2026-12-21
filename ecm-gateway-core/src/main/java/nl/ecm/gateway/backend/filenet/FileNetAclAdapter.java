package nl.ecm.gateway.backend.filenet;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.filenet.api.collection.AccessPermissionList;
import com.filenet.api.collection.GroupSet;
import com.filenet.api.collection.UserSet;
import com.filenet.api.constants.AccessType;
import com.filenet.api.constants.PermissionSource;
import com.filenet.api.constants.PrincipalSearchAttribute;
import com.filenet.api.constants.PrincipalSearchSortType;
import com.filenet.api.constants.PrincipalSearchType;
import com.filenet.api.constants.PropertyNames;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.core.Document;
import com.filenet.api.core.EntireNetwork;
import com.filenet.api.core.Factory;
import com.filenet.api.core.Folder;
import com.filenet.api.core.IndependentObject;
import com.filenet.api.property.FilterElement;
import com.filenet.api.property.PropertyFilter;
import com.filenet.api.security.AccessPermission;
import com.filenet.api.security.Group;
import com.filenet.api.security.Realm;
import com.filenet.api.security.User;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import org.jboss.logging.Logger;

/**
 * Native IBM FileNet P8 5.7 CPE ACL adapter translating Gateway RBAC {@link NodeAcl} assignments
 * into native {@link AccessPermission} entries (ALLOW/DENY, {@code AccessRight} bitmask, and
 * {@code InheritableDepth}) via {@code Jace.jar}.
 */
@ApplicationScoped
public class FileNetAclAdapter implements NativeAclSyncPort {

    private static final Logger LOG = Logger.getLogger(FileNetAclAdapter.class);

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
            boolean isFolder = obj instanceof Folder;
            AccessPermissionList perms = extractPermissions(obj);
            return new JsonObject()
                    .put("backend", backendName())
                    .put("path", path.value())
                    .put("objectType", isFolder ? "Folder" : "Document")
                    .put("permissions", serializePermissions(perms, isFolder));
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
                // Explicit depth overrides default (content roles -> -1 subtree, folder-only -> 0 this object)
                int depth;
                if (!isFolder) {
                    depth = 0;
                } else if (assignment.inheritableDepth() != null) {
                    depth = assignment.inheritableDepth();
                } else {
                    depth = (role != null && role.hasDocumentContentAccess()) ? -1 : 0;
                }
                int allowMask = 0;
                if (role != null) {
                    // When a folder ACL inherits to children (depth != 0), include document bits
                    // (e.g. VIEW_CONTENT, MINOR_VERSION) so documents in the folder actually inherit them.
                    allowMask = (isFolder && depth != 0)
                            ? (role.toFileNetAccessMask(true) | role.toFileNetAccessMask(false))
                            : role.toFileNetAccessMask(isFolder);
                }
                for (EcmCapability extra : assignment.extraAllow()) {
                    allowMask |= extra.fileNetAccessMask();
                }
                if (allowMask != 0) {
                    AccessPermission allowPerm = Factory.AccessPermission.createInstance();
                    allowPerm.set_GranteeName(assignment.grantee());
                    allowPerm.set_AccessType(AccessType.ALLOW);
                    allowPerm.set_AccessMask(allowMask);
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

    @Override
    public List<JsonObject> searchDirectoryGroups(GatewayPrincipal principal, String query, int limit) {
        int maxResults = Math.max(1, Math.min(limit, 200));
        String pattern = query == null ? "" : query.trim();
        try {
            return bridge.execute(principal, os -> {
                EntireNetwork network = Factory.EntireNetwork.fetchInstance(os.getConnection(), null);
                Realm realm = network.get_MyRealm();
                if (realm == null) {
                    return List.of();
                }
                String realmName = realm.get_Name();
                String effectivePattern = pattern.isEmpty() ? null : pattern;
                PrincipalSearchType searchType = pattern.isEmpty()
                        ? PrincipalSearchType.NONE
                        : PrincipalSearchType.CONTAINS;
                GroupSet groupSet = realm.findGroups(
                        effectivePattern,
                        searchType,
                        PrincipalSearchAttribute.SHORT_NAME,
                        PrincipalSearchSortType.ASCENDING,
                        maxResults,
                        null
                );
                List<JsonObject> out = new ArrayList<>();
                if (groupSet != null) {
                    Iterator<?> it = groupSet.iterator();
                    while (it.hasNext() && out.size() < maxResults) {
                        Object item = it.next();
                        if (item instanceof Group g) {
                            String shortName = safeNonBlank(g.get_ShortName(), g.get_Name());
                            String displayName = safeNonBlank(g.get_DisplayName(), shortName);
                            String dn = g.get_DistinguishedName();
                            String name = g.get_Name();
                            out.add(new JsonObject()
                                    .put("shortName", shortName)
                                    .put("displayName", displayName)
                                    .put("distinguishedName", dn)
                                    .put("name", name)
                                    .put("realm", realmName)
                                    .put("source", "FILENET_ISVD"));
                        }
                    }
                }
                return out;
            });
        } catch (Exception e) {
            LOG.warnf("FileNet realm group lookup failed (pattern='%s'): %s", pattern, e.getMessage());
            return List.of();
        }
    }

    @Override
    public List<JsonObject> searchDirectoryUsers(GatewayPrincipal principal, String query, int limit) {
        int maxResults = Math.max(1, Math.min(limit, 200));
        String pattern = query == null ? "" : query.trim();
        try {
            return bridge.execute(principal, os -> {
                EntireNetwork network = Factory.EntireNetwork.fetchInstance(os.getConnection(), null);
                Realm realm = network.get_MyRealm();
                if (realm == null) {
                    return List.of();
                }
                String realmName = realm.get_Name();
                String effectivePattern = pattern.isEmpty() ? null : pattern;
                PrincipalSearchType searchType = pattern.isEmpty()
                        ? PrincipalSearchType.NONE
                        : PrincipalSearchType.CONTAINS;
                UserSet userSet = realm.findUsers(
                        effectivePattern,
                        searchType,
                        PrincipalSearchAttribute.SHORT_NAME,
                        PrincipalSearchSortType.ASCENDING,
                        maxResults,
                        null
                );
                List<JsonObject> out = new ArrayList<>();
                if (userSet != null) {
                    Iterator<?> it = userSet.iterator();
                    while (it.hasNext() && out.size() < maxResults) {
                        Object item = it.next();
                        if (item instanceof User u) {
                            String shortName = safeNonBlank(u.get_ShortName(), u.get_Name());
                            String displayName = safeNonBlank(u.get_DisplayName(), shortName);
                            String dn = u.get_DistinguishedName();
                            String email = u.get_Email();
                            String name = u.get_Name();
                            out.add(new JsonObject()
                                    .put("shortName", shortName)
                                    .put("displayName", displayName)
                                    .put("distinguishedName", dn)
                                    .put("email", email)
                                    .put("name", name)
                                    .put("realm", realmName)
                                    .put("source", "FILENET_ISVD"));
                        }
                    }
                }
                return out;
            });
        } catch (Exception e) {
            LOG.warnf("FileNet realm user lookup failed (pattern='%s'): %s", pattern, e.getMessage());
            return List.of();
        }
    }

    @Override
    public List<String> resolveUserGroups(GatewayPrincipal principal, String userName) {
        if (userName == null || userName.isBlank()) {
            return List.of();
        }
        String target = userName.trim();
        try {
            return bridge.execute(principal, os -> {
                PropertyFilter pf = new PropertyFilter();
                pf.setMaxRecursion(2);
                pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.SHORT_NAME, null));
                pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.NAME, null));
                pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.MEMBER_OF_GROUPS, null));

                User user = null;
                try {
                    user = Factory.User.fetchInstance(os.getConnection(), target, pf);
                } catch (Exception ignored) {
                    // Fall back to realm EXACT search if shortName isn't directly resolvable
                }
                if (user == null) {
                    EntireNetwork network = Factory.EntireNetwork.fetchInstance(os.getConnection(), null);
                    Realm realm = network.get_MyRealm();
                    if (realm != null) {
                        UserSet us = realm.findUsers(
                                target,
                                PrincipalSearchType.EXACT,
                                PrincipalSearchAttribute.SHORT_NAME,
                                PrincipalSearchSortType.ASCENDING,
                                1,
                                pf
                        );
                        if (us != null) {
                            Iterator<?> it = us.iterator();
                            if (it.hasNext() && it.next() instanceof User found) {
                                user = found;
                            }
                        }
                    }
                }
                if (user == null) {
                    return List.of();
                }
                Set<String> groups = new LinkedHashSet<>();
                GroupSet memberOf = user.get_MemberOfGroups();
                if (memberOf != null) {
                    Iterator<?> it = memberOf.iterator();
                    while (it.hasNext()) {
                        Object item = it.next();
                        if (item instanceof Group g) {
                            String sn = safeNonBlank(g.get_ShortName(), g.get_Name());
                            if (!sn.isEmpty()) {
                                groups.add(sn);
                            }
                        }
                    }
                }
                return List.copyOf(groups);
            });
        } catch (Exception e) {
            LOG.warnf("FileNet user group-membership lookup failed (user='%s'): %s", target, e.getMessage());
            return List.of();
        }
    }

    private static String safeNonBlank(String primary, String fallback) {
        if (primary != null && !primary.isBlank()) {
            return primary.trim();
        }
        return fallback == null ? "" : fallback.trim();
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

    private static JsonArray serializePermissions(AccessPermissionList list, boolean isFolder) {
        JsonArray arr = new JsonArray();
        if (list == null) {
            return arr;
        }
        Iterator<?> it = list.iterator();
        while (it.hasNext()) {
            Object item = it.next();
            if (item instanceof AccessPermission perm) {
                int rawMask = perm.get_AccessMask() != null ? perm.get_AccessMask() : 0;
                int depth = perm.get_InheritableDepth() != null ? perm.get_InheritableDepth() : 0;
                String rawSource = String.valueOf(perm.get_PermissionSource());
                arr.add(new JsonObject()
                        .put("granteeName", perm.get_GranteeName())
                        .put("granteeType", String.valueOf(perm.get_GranteeType()))
                        .put("accessType", String.valueOf(perm.get_AccessType()))
                        .put("accessMask", rawMask)
                        .put("decodedMask", FileNetAccessMaskDecoder.decode(rawMask, isFolder))
                        .put("permissionSource", rawSource)
                        .put("sourceCategory", FileNetAccessMaskDecoder.normalizeSourceCategory(rawSource))
                        .put("sourceLabel", FileNetAccessMaskDecoder.describeSource(rawSource))
                        .put("inheritableDepth", depth)
                        .put("depthLabel", FileNetAccessMaskDecoder.describeDepth(depth)));
            }
        }
        return arr;
    }
}
