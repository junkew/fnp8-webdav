package nl.ecm.gateway.core.port;

import java.util.List;

import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;

/**
 * Optional backend port for synchronizing Gateway RBAC {@link NodeAcl} definitions with an
 * underlying ECM's native ACL mechanism (e.g. IBM FileNet P8 {@code AccessPermissionList}).
 */
public interface NativeAclSyncPort {

    String backendName();

    JsonObject inspectNativeAcl(GatewayPrincipal principal, DavPath path);

    JsonObject syncToNativeAcl(
            GatewayPrincipal principal,
            DavPath path,
            NodeAcl nodeAcl,
            List<RoleDefinition> roleCatalog
    );

    /**
     * Optional live directory group search via the underlying ECM's configured LDAP/ISVD realm
     * (e.g. FileNet P8 {@code EntireNetwork.get_MyRealm().findGroups(...)}).
     */
    default List<JsonObject> searchDirectoryGroups(GatewayPrincipal principal, String query, int limit) {
        return List.of();
    }

    /**
     * Optional live directory user search via the underlying ECM's configured LDAP/ISVD realm
     * (e.g. FileNet P8 {@code EntireNetwork.get_MyRealm().findUsers(...)}).
     */
    default List<JsonObject> searchDirectoryUsers(GatewayPrincipal principal, String query, int limit) {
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
