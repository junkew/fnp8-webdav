package nl.ecm.gateway.core.state;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;

/**
 * Hexagonal port for Application / User Experience State cleanly separated from the ECM Content Store
 * (IBM FileNet P8): configurable role catalog, node ACL assignments, per-user favorites, and
 * per-user notification subscriptions.
 *
 * <p>Ships with two drop-in backends selected via {@code gateway.state.backend}:
 * <ul>
 *   <li>{@code filesystem} — zero-dependency local JSON files for instant dev/sandbox testing.</li>
 *   <li>{@code postgresql} — scalable JDBC relational store for 10,000+ users in MicroShift/OpenShift.</li>
 * </ul>
 */
public interface AppStateStore {

    String backendName();

    default Set<String> aliases() {
        return Set.of();
    }

    // --- Configurable Role Catalog ---
    List<RoleDefinition> listRoles();

    Optional<RoleDefinition> findRole(String roleId);

    RoleDefinition saveRole(RoleDefinition role);

    boolean deleteRole(String roleId);

    void resetDefaultRoles();

    // --- Node ACLs ---
    Optional<NodeAcl> findNodeAcl(DavPath path);

    default Map<DavPath, NodeAcl> findNodeAcls(List<DavPath> paths) {
        if (paths == null || paths.isEmpty()) {
            return Map.of();
        }
        Map<DavPath, NodeAcl> out = new java.util.LinkedHashMap<>();
        for (DavPath p : paths) {
            if (p != null) {
                findNodeAcl(p).ifPresent(acl -> out.put(p, acl));
            }
        }
        return Map.copyOf(out);
    }

    List<NodeAcl> listNodeAcls();

    NodeAcl saveNodeAcl(NodeAcl acl);

    void deleteNodeAcl(DavPath path);

    // --- Per-User Favorites (10k+ user scale) ---
    List<UserFavorite> listFavorites(String userId);

    UserFavorite saveFavorite(UserFavorite favorite);

    boolean removeFavorite(String userId, String nodePath);

    // --- Per-User Notification Subscriptions ---
    List<UserSubscription> listSubscriptions(String userId);

    UserSubscription saveSubscription(UserSubscription subscription);

    boolean removeSubscription(String userId, String nodePath);

    // --- Backend-Agnostic Node Metadata & Folder Write-Policy Overlay (for FileNet/OpenText without schema edits) ---
    default Map<String, String> findNodeMetadata(DavPath path) {
        return Map.of();
    }

    default Map<DavPath, Map<String, String>> findNodeMetadataBatch(List<DavPath> paths) {
        if (paths == null || paths.isEmpty()) {
            return Map.of();
        }
        Map<DavPath, Map<String, String>> out = new java.util.LinkedHashMap<>();
        for (DavPath p : paths) {
            if (p != null) {
                Map<String, String> m = findNodeMetadata(p);
                if (!m.isEmpty()) {
                    out.put(p, m);
                }
            }
        }
        return Map.copyOf(out);
    }

    default void saveNodeMetadata(DavPath path, Map<String, String> properties) {
    }

    default void deleteNodeMetadata(DavPath path) {
    }

    default void moveNodeMetadata(DavPath source, DavPath destination) {
        if (source == null || destination == null || source.equals(destination)) {
            return;
        }
        Map<String, String> existing = findNodeMetadata(source);
        if (!existing.isEmpty()) {
            saveNodeMetadata(destination, existing);
        }
        deleteNodeMetadata(source);
    }

    // --- Delegated Department / Subtree Administration Scopes ---
    default List<DepartmentScope> listDepartmentScopes() {
        return List.of();
    }

    default DepartmentScope saveDepartmentScope(DepartmentScope scope) {
        return scope;
    }

    default boolean deleteDepartmentScope(String scopeId) {
        return false;
    }

    // --- Compliance Before/After ACL Audit Trail ---
    default void appendAclAudit(AclAuditEntry entry) {
    }

    default List<AclAuditEntry> listAclAudit(String pathPrefix, String actor, int limit) {
        return List.of();
    }

    // --- Multi-Pod Shared Ephemeral Staging for Office Lock / Safe-Save Temp Files ---
    default void saveStagedTempFile(StagedTempFile file) {
    }

    default Optional<StagedTempFile> findStagedTempFile(DavPath path) {
        return Optional.empty();
    }

    default boolean deleteStagedTempFile(DavPath path) {
        return false;
    }
}
