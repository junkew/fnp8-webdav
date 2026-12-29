package nl.ecm.gateway.core.port;

import java.util.List;

import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;

/**
 * Optional backend port for reading and writing an underlying ECM's native ACL mechanism
 * (e.g. IBM FileNet P8 {@code AccessPermissionList}, {@code InheritParentPermissions}, and
 * document {@code SecurityFolder} parentage) directly as the single source of truth.
 */
public interface NativeAclSyncPort {

    /**
     * Direct native ACL entry written directly to FileNet CPE without a separate Gateway ACL copy.
     */
    record NativePermissionEntry(
            String granteeName,
            String accessType,
            int accessMask,
            int inheritableDepth
    ) {
        public NativePermissionEntry {
            granteeName = granteeName == null ? "" : granteeName.trim();
            accessType = (accessType != null && accessType.toUpperCase().contains("DENY")) ? "DENY" : "ALLOW";
        }
    }

    String backendName();

    ObjectNode inspectNativeAcl(GatewayPrincipal principal, DavPath path);

    ObjectNode syncToNativeAcl(
            GatewayPrincipal principal,
            DavPath path,
            NodeAcl nodeAcl,
            List<RoleDefinition> roleCatalog
    );

    /**
     * Directly updates native direct permissions and {@code InheritParentPermissions} on a folder
     * or document in the underlying ECM (source-of-truth editing).
     */
    default ObjectNode saveDirectNativeAcl(
            GatewayPrincipal principal,
            DavPath path,
            boolean inheritParentPermissions,
            List<NativePermissionEntry> directEntries
    ) {
        throw new UnsupportedOperationException("Direct native ACL editing is not supported by backend: " + backendName());
    }

    /**
     * Links existing documents in a folder (or subtree) to their parent folder's {@code SecurityFolder}
     * so they dynamically inherit folder ACL changes. Supports {@code dryRun=true} preview.
     */
    default ObjectNode linkDocumentsToSecurityFolder(
            GatewayPrincipal principal,
            DavPath folderPath,
            boolean recursive,
            boolean dryRun
    ) {
        throw new UnsupportedOperationException("SecurityFolder linking is not supported by backend: " + backendName());
    }

    /**
     * Explicit on-demand subtree ACL scan (e.g. FileNet {@code INSUBFOLDER} query) returning
     * per-folder custom-ACL flags and live permissions without background crawling.
     */
    default ObjectNode scanSubtreeNativeAcls(
            GatewayPrincipal principal,
            DavPath rootPath,
            int maxFolders
    ) {
        throw new UnsupportedOperationException("Subtree native ACL scan is not supported by backend: " + backendName());
    }

    /**
     * Optional live directory group search via the underlying ECM's configured LDAP/ISVD realm
     * (e.g. FileNet P8 {@code EntireNetwork.get_MyRealm().findGroups(...)}).
     */
    default List<ObjectNode> searchDirectoryGroups(GatewayPrincipal principal, String query, int limit) {
        return List.of();
    }

    /**
     * Optional live directory user search via the underlying ECM's configured LDAP/ISVD realm
     * (e.g. FileNet P8 {@code EntireNetwork.get_MyRealm().findUsers(...)}).
     */
    default List<ObjectNode> searchDirectoryUsers(GatewayPrincipal principal, String query, int limit) {
        return List.of();
    }

    /**
     * Optional live group-membership lookup for a specific directory user (e.g. FileNet P8
     * {@code User.get_MemberOfGroups()}), powering realistic permission simulation for 20k+ users.
     */
    default List<String> resolveUserGroups(GatewayPrincipal principal, String userName) {
        return List.of();
    }
}
