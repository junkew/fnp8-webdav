package nl.ecm.gateway.backend.filenet;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.filenet.api.collection.AccessPermissionList;
import com.filenet.api.collection.GroupSet;
import com.filenet.api.collection.IndependentObjectSet;
import com.filenet.api.collection.ReferentialContainmentRelationshipSet;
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
import com.filenet.api.core.ReferentialContainmentRelationship;
import com.filenet.api.core.UpdatingBatch;
import com.filenet.api.property.FilterElement;
import com.filenet.api.property.PropertyFilter;
import com.filenet.api.query.SearchSQL;
import com.filenet.api.query.SearchScope;
import com.filenet.api.security.AccessPermission;
import com.filenet.api.security.Group;
import com.filenet.api.security.Realm;
import com.filenet.api.security.User;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.json.CoreJson;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Native IBM FileNet P8 5.7 CPE ACL adapter translating Gateway RBAC {@link NodeAcl} assignments
 * into native {@link AccessPermission} entries (ALLOW/DENY, {@code AccessRight} bitmask, and
 * {@code InheritableDepth}) via {@code Jace.jar}.
 */
public class FileNetAclAdapter implements NativeAclSyncPort {

    private static final Logger LOG = LoggerFactory.getLogger(FileNetAclAdapter.class);

    private final FNClient fnClient;
    private final FileNetDavRepository fileNetRepo;

    public FileNetAclAdapter(FNClient fnClient, FileNetDavRepository fileNetRepo) {
        this.fnClient = fnClient;
        this.fileNetRepo = fileNetRepo;
    }

    @Override
    public String backendName() {
        return "filenet";
    }

    @Override
    public ObjectNode inspectNativeAcl(GatewayPrincipal principal, DavPath path) {
        return fnClient.execute(principal, os -> {
            IndependentObject obj = fileNetRepo.resolveFolderOrDocumentOrThrow(os, path);
            return buildInspectionPayload(obj, path.value());
        });
    }

    @Override
    @SuppressWarnings("unchecked")
    public ObjectNode saveDirectNativeAcl(
            GatewayPrincipal principal,
            DavPath path,
            boolean inheritParentPermissions,
            List<NativePermissionEntry> directEntries
    ) {
        fnClient.requireWritable();
        return fnClient.execute(principal, os -> {
            IndependentObject obj = fileNetRepo.resolveFolderOrDocumentOrThrow(os, path);
            boolean isFolder = obj instanceof Folder;
            AccessPermissionList existing = extractPermissions(obj);
            AccessPermissionList updated = Factory.AccessPermission.createList();

            // Preserve non-direct permissions; drop SOURCE_PARENT when breaking inheritance
            if (existing != null) {
                Iterator<?> it = existing.iterator();
                while (it.hasNext()) {
                    Object item = it.next();
                    if (item instanceof AccessPermission perm) {
                        PermissionSource src = perm.get_PermissionSource();
                        if (src == PermissionSource.SOURCE_DIRECT) {
                            continue;
                        }
                        if (!inheritParentPermissions && src == PermissionSource.SOURCE_PARENT) {
                            continue;
                        }
                        updated.add(perm);
                    }
                }
            }

            int savedAllow = 0;
            int savedDeny = 0;
            if (directEntries != null) {
                for (NativePermissionEntry entry : directEntries) {
                    if (entry == null || entry.granteeName() == null || entry.granteeName().isBlank() || entry.accessMask() == 0) {
                        continue;
                    }
                    AccessPermission perm = Factory.AccessPermission.createInstance();
                    perm.set_GranteeName(entry.granteeName());
                    boolean isDeny = "DENY".equalsIgnoreCase(entry.accessType());
                    perm.set_AccessType(isDeny ? AccessType.DENY : AccessType.ALLOW);
                    perm.set_AccessMask(entry.accessMask());
                    perm.set_InheritableDepth(isFolder ? entry.inheritableDepth() : 0);
                    updated.add(perm);
                    if (isDeny) {
                        savedDeny++;
                    } else {
                        savedAllow++;
                    }
                }
            }

            if (obj instanceof Folder folder) {
                folder.set_InheritParentPermissions(inheritParentPermissions);
                folder.set_Permissions(updated);
                folder.save(RefreshMode.REFRESH);
            } else if (obj instanceof Document doc) {
                doc.set_Permissions(updated);
                doc.save(RefreshMode.REFRESH);
            }

            ObjectNode inspection = buildInspectionPayload(obj, path.value());
            fnClient.invalidatePath(path, fnClient.toFileNetPath(path));
            inspection.put("ok", true)
                    .put("savedAllowEntries", savedAllow)
                    .put("savedDenyEntries", savedDeny);
            return inspection;
        });
    }

    @Override
    public ObjectNode linkDocumentsToSecurityFolder(
            GatewayPrincipal principal,
            DavPath folderPath,
            boolean recursive,
            boolean dryRun
    ) {
        if (!dryRun) {
            fnClient.requireWritable();
        }
        String fnFolderPath = fnClient.toFileNetPath(folderPath);
        return fnClient.execute(principal, os -> {
            Folder rootFolder = Factory.Folder.fetchInstance(os, fnFolderPath, null);
            List<Folder> foldersToProcess = new ArrayList<>();
            foldersToProcess.add(rootFolder);

            boolean truncatedFolders = false;
            if (recursive) {
                SearchSQL sql = new SearchSQL();
                if ("/".equals(fnFolderPath)) {
                    sql.setQueryString("SELECT This, Id, PathName FROM Folder");
                } else {
                    sql.setQueryString("SELECT This, Id, PathName FROM Folder WHERE This INSUBFOLDER '"
                            + FNClient.escapeSqlLiteral(fnFolderPath) + "'");
                }
                PropertyFilter folderPf = new PropertyFilter();
                folderPf.setMaxRecursion(2);
                folderPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.ID, null));
                folderPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.PATH_NAME, null));
                folderPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.CONTAINED_DOCUMENTS, null));
                SearchScope scope = new SearchScope(os);
                IndependentObjectSet set = scope.fetchObjects(sql, 200, folderPf, Boolean.TRUE);
                Iterator<?> it = set.iterator();
                while (it.hasNext()) {
                    if (foldersToProcess.size() >= 500) {
                        truncatedFolders = true;
                        break;
                    }
                    Object item = it.next();
                    if (item instanceof Folder sub && !sub.get_Id().equals(rootFolder.get_Id())) {
                        foldersToProcess.add(sub);
                    }
                }
            }

            PropertyFilter docPf = new PropertyFilter();
            docPf.setMaxRecursion(2);
            docPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.ID, null));
            docPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.NAME, null));
            docPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, "DocumentTitle", null));
            docPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.PATH_NAME, null));
            docPf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.SECURITY_FOLDER, null));

            int totalDocs = 0;
            int alreadyLinked = 0;
            int needsLinking = 0;
            int linkedNow = 0;
            int errorCount = 0;
            ArrayNode samples = CoreJson.arrayNode();
            ArrayNode errors = CoreJson.arrayNode();
            final int batchChunkSize = 50;
            List<Document> pendingBatchDocs = new ArrayList<>(batchChunkSize);
            PropertyFilter folderLinkPf = FNClient.folderContaineeLinkFilter();

            for (Folder folder : foldersToProcess) {
                Folder hydratedFolder = Factory.Folder.fetchInstance(os, folder.get_Id(), folderLinkPf);
                String currentPath = safeNonBlank(hydratedFolder.get_PathName(), folderPath.value());
                ReferentialContainmentRelationshipSet containees = hydratedFolder.get_Containees();
                if (containees == null) {
                    continue;
                }
                for (ReferentialContainmentRelationship rcr : FNClient.toListBounded(
                        containees, ReferentialContainmentRelationship.class, fnClient.defaultPageSize(), 5_000)) {
                    IndependentObject head = rcr.get_Head();
                    if (!(head instanceof Document doc)) {
                        continue;
                    }
                    totalDocs++;
                    try {
                        Document hydrated = Factory.Document.fetchInstance(os, doc.get_Id(), docPf);
                        Folder secFolder = hydrated.get_SecurityFolder();
                        boolean linkedToThis = secFolder != null && secFolder.get_Id().equals(hydratedFolder.get_Id());
                        if (linkedToThis) {
                            alreadyLinked++;
                            continue;
                        }
                        needsLinking++;
                        String title = safeNonBlank(rcr.get_ContainmentName(),
                                safeNonBlank(hydrated.get_Name(), String.valueOf(hydrated.get_Id())));
                        if (samples.size() < 25) {
                            samples.add(CoreJson.objectNode()
                                    .put("folderPath", currentPath)
                                    .put("documentName", title)
                                    .put("previousSecurityFolder",
                                            secFolder == null ? null : safeNonBlank(secFolder.get_PathName(), secFolder.get_Id().toString())));
                        }
                        if (!dryRun) {
                            hydrated.set_SecurityFolder(hydratedFolder);
                            pendingBatchDocs.add(hydrated);
                            if (pendingBatchDocs.size() >= batchChunkSize) {
                                int[] counts = flushSecurityFolderBatch(os, pendingBatchDocs, currentPath, errors);
                                linkedNow += counts[0];
                                errorCount += counts[1];
                                pendingBatchDocs.clear();
                            }
                        }
                    } catch (Exception e) {
                        errorCount++;
                        if (errors.size() < 15) {
                            errors.add(currentPath + ": " + e.getMessage());
                        }
                    }
                }
            }
            if (!dryRun && !pendingBatchDocs.isEmpty()) {
                int[] counts = flushSecurityFolderBatch(os, pendingBatchDocs, folderPath.value(), errors);
                linkedNow += counts[0];
                errorCount += counts[1];
                pendingBatchDocs.clear();
            }

            ObjectNode out = CoreJson.objectNode()
                    .put("ok", true)
                    .put("backend", backendName())
                    .put("path", folderPath.value())
                    .put("recursive", recursive)
                    .put("dryRun", dryRun)
                    .put("foldersScanned", foldersToProcess.size())
                    .put("truncatedFolders", truncatedFolders)
                    .put("totalDocuments", totalDocs)
                    .put("alreadyLinked", alreadyLinked)
                    .put("needsLinking", needsLinking)
                    .put("linkedNow", linkedNow)
                    .put("errorCount", errorCount);
            out.set("samples", samples);
            out.set("errors", errors);
            return out;
        });
    }

    @Override
    public ObjectNode scanSubtreeNativeAcls(GatewayPrincipal principal, DavPath rootPath, int maxFolders) {
        int cap = Math.max(1, Math.min(maxFolders <= 0 ? 500 : maxFolders, 2000));
        return fnClient.execute(principal, os -> {
            PropertyFilter pf = new PropertyFilter();
            pf.setMaxRecursion(2);
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.ID, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.PATH_NAME, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.INHERIT_PARENT_PERMISSIONS, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.PERMISSIONS, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.OWNER, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.CREATOR, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.ACCESS_MASK, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.GRANTEE_NAME, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.GRANTEE_TYPE, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.ACCESS_TYPE, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.PERMISSION_SOURCE, null));
            pf.addIncludeProperty(new FilterElement(null, null, Boolean.TRUE, PropertyNames.INHERITABLE_DEPTH, null));

            Map<String, Folder> scanned = new LinkedHashMap<>();
            String fnRootPath = fnClient.toFileNetPath(rootPath);
            Folder rootFolder = Factory.Folder.fetchInstance(os, fnRootPath, pf);
            scanned.put(rootPath.value(), rootFolder);

            boolean truncated = false;
            SearchSQL sql = new SearchSQL();
            if ("/".equals(fnRootPath)) {
                sql.setQueryString("SELECT This, Id, PathName, InheritParentPermissions, Permissions, Owner, Creator FROM Folder");
            } else {
                sql.setQueryString("SELECT This, Id, PathName, InheritParentPermissions, Permissions, Owner, Creator FROM Folder "
                        + "WHERE This INSUBFOLDER '" + FNClient.escapeSqlLiteral(fnRootPath) + "'");
            }
            sql.setMaxRecords(cap);
            sql.setTimeLimit(15);
            SearchScope scope = new SearchScope(os);
            IndependentObjectSet set = scope.fetchObjects(sql, 200, pf, Boolean.TRUE);
            Iterator<?> it = set.iterator();
            while (it.hasNext()) {
                if (scanned.size() >= cap) {
                    truncated = true;
                    break;
                }
                Object item = it.next();
                if (item instanceof Folder f) {
                    String rawFnPath = safeNonBlank(f.get_PathName(), "/");
                    fnClient.fromFileNetPath(rawFnPath).ifPresent(p -> scanned.putIfAbsent(p.value(), f));
                }
            }

            ArrayNode foldersArr = CoreJson.arrayNode();
            Map<String, Set<String>> groupFolders = new LinkedHashMap<>();
            int customAclFolders = 0;
            int brokenInheritanceFolders = 0;

            for (Map.Entry<String, Folder> entry : scanned.entrySet()) {
                String folderPath = entry.getKey();
                Folder f = entry.getValue();
                boolean inherit = !Boolean.FALSE.equals(f.get_InheritParentPermissions());
                ArrayNode perms = serializePermissions(f.get_Permissions(), true);
                int directCount = 0;
                int inheritedCount = 0;
                Set<String> directGrantees = new LinkedHashSet<>();

                for (int i = 0; i < perms.size(); i++) {
                    ObjectNode p = CoreJson.getObjectAt(perms, i);
                    String cat = CoreJson.getString(p, "sourceCategory", "DIRECT");
                    String g = CoreJson.getString(p, "granteeName", "");
                    if ("DIRECT".equals(cat)) {
                        directCount++;
                        if (!g.isBlank()) {
                            directGrantees.add(g);
                            groupFolders.computeIfAbsent(g, k -> new LinkedHashSet<>()).add(folderPath);
                        }
                    } else if ("INHERITED".equals(cat)) {
                        inheritedCount++;
                    }
                }

                boolean hasCustom = !inherit || directCount > 0;
                if (hasCustom) {
                    customAclFolders++;
                }
                if (!inherit) {
                    brokenInheritanceFolders++;
                }

                ObjectNode folderObj = CoreJson.objectNode()
                        .put("path", folderPath)
                        .put("inheritParentPermissions", inherit)
                        .put("directCount", directCount)
                        .put("inheritedCount", inheritedCount)
                        .put("hasCustomAcl", hasCustom)
                        .put("owner", safeNonBlank(f.get_Owner(), ""))
                        .put("creator", safeNonBlank(f.get_Creator(), ""));
                folderObj.set("directGrantees", CoreJson.stringArray(directGrantees));
                folderObj.set("permissions", perms);
                foldersArr.add(folderObj);
            }

            ObjectNode groupUsage = CoreJson.objectNode();
            for (Map.Entry<String, Set<String>> ge : groupFolders.entrySet()) {
                groupUsage.set(ge.getKey(), CoreJson.stringArray(ge.getValue()));
            }

            ObjectNode out = CoreJson.objectNode()
                    .put("ok", true)
                    .put("backend", backendName())
                    .put("rootPath", rootPath.value())
                    .put("scannedFolderCount", foldersArr.size())
                    .put("customAclFolderCount", customAclFolders)
                    .put("brokenInheritanceCount", brokenInheritanceFolders)
                    .put("truncated", truncated);
            out.set("folders", foldersArr);
            out.set("groupUsage", groupUsage);
            return out;
        });
    }

    @Override
    @SuppressWarnings("unchecked")
    public ObjectNode syncToNativeAcl(
            GatewayPrincipal principal,
            DavPath path,
            NodeAcl nodeAcl,
            List<RoleDefinition> roleCatalog
    ) {
        fnClient.requireWritable();
        Map<String, RoleDefinition> rolesById = new LinkedHashMap<>();
        for (RoleDefinition r : roleCatalog) {
            rolesById.put(r.roleId(), r);
        }

        return fnClient.execute(principal, os -> {
            IndependentObject obj = fileNetRepo.resolveFolderOrDocumentOrThrow(os, path);
            boolean isFolder = obj instanceof Folder;
            AccessPermissionList existing = extractPermissions(obj);
            AccessPermissionList updated = Factory.AccessPermission.createList();

            // Preserve inherited/system permissions unless inheritance is explicitly broken
            if (existing != null) {
                Iterator<?> it = existing.iterator();
                while (it.hasNext()) {
                    Object item = it.next();
                    if (item instanceof AccessPermission perm) {
                        PermissionSource src = perm.get_PermissionSource();
                        if (src == PermissionSource.SOURCE_DIRECT) {
                            continue;
                        }
                        if (!nodeAcl.inheritFromParent() && src == PermissionSource.SOURCE_PARENT) {
                            continue;
                        }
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
                    denyPerm.set_InheritableDepth(depth);
                    updated.add(denyPerm);
                    syncedDeny++;
                }
            }

            if (obj instanceof Folder folder) {
                folder.set_InheritParentPermissions(nodeAcl.inheritFromParent());
                folder.set_Permissions(updated);
                folder.save(RefreshMode.REFRESH);
            } else if (obj instanceof Document doc) {
                doc.set_Permissions(updated);
                doc.save(RefreshMode.REFRESH);
            }
            fnClient.invalidatePath(path, fnClient.toFileNetPath(path));

            return CoreJson.objectNode()
                    .put("ok", true)
                    .put("backend", backendName())
                    .put("path", path.value())
                    .put("syncedAllowEntries", syncedAllow)
                    .put("syncedDenyEntries", syncedDeny);
        });
    }

    @Override
    public List<ObjectNode> searchDirectoryGroups(GatewayPrincipal principal, String query, int limit) {
        int maxResults = Math.max(1, Math.min(limit, 200));
        String pattern = query == null ? "" : query.trim();
        try {
            return fnClient.execute(principal, os -> {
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
                List<ObjectNode> out = new ArrayList<>();
                if (groupSet != null) {
                    Iterator<?> it = groupSet.iterator();
                    while (it.hasNext() && out.size() < maxResults) {
                        Object item = it.next();
                        if (item instanceof Group g) {
                            String shortName = safeNonBlank(g.get_ShortName(), g.get_Name());
                            String displayName = safeNonBlank(g.get_DisplayName(), shortName);
                            String dn = g.get_DistinguishedName();
                            String name = g.get_Name();
                            out.add(CoreJson.objectNode()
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
            LOG.warn("FileNet realm group lookup failed (pattern='{}'): {}", pattern, e.getMessage());
            return List.of();
        }
    }

    @Override
    public List<ObjectNode> searchDirectoryUsers(GatewayPrincipal principal, String query, int limit) {
        int maxResults = Math.max(1, Math.min(limit, 200));
        String pattern = query == null ? "" : query.trim();
        try {
            return fnClient.execute(principal, os -> {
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
                List<ObjectNode> out = new ArrayList<>();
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
                            out.add(CoreJson.objectNode()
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
            LOG.warn("FileNet realm user lookup failed (pattern='{}'): {}", pattern, e.getMessage());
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
            return fnClient.execute(principal, os -> {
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
            LOG.warn("FileNet user group-membership lookup failed (user='{}'): {}", target, e.getMessage());
            return List.of();
        }
    }

    private ObjectNode buildInspectionPayload(IndependentObject obj, String path) {
        boolean isFolder = obj instanceof Folder;
        AccessPermissionList perms = extractPermissions(obj);
        boolean inheritParent = true;
        String owner = "";
        String creator = "";
        String securityFolderPath = null;
        if (obj instanceof Folder folder) {
            inheritParent = !Boolean.FALSE.equals(folder.get_InheritParentPermissions());
            owner = safeNonBlank(folder.get_Owner(), "");
            creator = safeNonBlank(folder.get_Creator(), "");
        } else if (obj instanceof Document doc) {
            owner = safeNonBlank(doc.get_Owner(), "");
            creator = safeNonBlank(doc.get_Creator(), "");
            try {
                Folder sf = doc.get_SecurityFolder();
                if (sf != null) {
                    securityFolderPath = safeNonBlank(sf.get_PathName(), sf.get_Id().toString());
                } else {
                    inheritParent = false;
                }
            } catch (Exception ignored) {
            }
        }
        ObjectNode out = CoreJson.objectNode()
                .put("backend", backendName())
                .put("path", path)
                .put("objectType", isFolder ? "Folder" : "Document")
                .put("inheritParentPermissions", inheritParent)
                .put("owner", owner)
                .put("creator", creator);
        out.set("permissions", serializePermissions(perms, isFolder));
        if (securityFolderPath != null) {
            out.put("securityFolderPath", securityFolderPath);
        }
        return out;
    }

    private int[] flushSecurityFolderBatch(
            com.filenet.api.core.ObjectStore os,
            List<Document> docs,
            String contextPath,
            ArrayNode errors
    ) {
        try {
            UpdatingBatch batch = fnClient.createUpdatingBatch(os, RefreshMode.NO_REFRESH);
            for (Document doc : docs) {
                batch.add(doc, null);
            }
            if (batch.hasPendingExecute()) {
                batch.updateBatch();
            }
            return new int[]{docs.size(), 0};
        } catch (Exception batchErr) {
            LOG.warn("UpdatingBatch security-folder link failed on {} ({} docs), falling back to per-doc save: {}",
                    contextPath, docs.size(), batchErr.getMessage());
            int ok = 0;
            int err = 0;
            for (Document doc : docs) {
                try {
                    doc.save(RefreshMode.NO_REFRESH);
                    ok++;
                } catch (Exception e) {
                    err++;
                    if (errors.size() < 15) {
                        errors.add(contextPath + ": " + e.getMessage());
                    }
                }
            }
            return new int[]{ok, err};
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

    private static ArrayNode serializePermissions(AccessPermissionList list, boolean isFolder) {
        ArrayNode arr = CoreJson.arrayNode();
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
                ObjectNode permObj = CoreJson.objectNode()
                        .put("granteeName", perm.get_GranteeName())
                        .put("granteeType", String.valueOf(perm.get_GranteeType()))
                        .put("accessType", String.valueOf(perm.get_AccessType()))
                        .put("accessMask", rawMask)
                        .put("permissionSource", rawSource)
                        .put("sourceCategory", FileNetAccessMaskDecoder.normalizeSourceCategory(rawSource))
                        .put("sourceLabel", FileNetAccessMaskDecoder.describeSource(rawSource))
                        .put("inheritableDepth", depth)
                        .put("depthLabel", FileNetAccessMaskDecoder.describeDepth(depth));
                permObj.set("decodedMask", FileNetAccessMaskDecoder.decode(rawMask, isFolder));
                arr.add(permObj);
            }
        }
        return arr;
    }
}
