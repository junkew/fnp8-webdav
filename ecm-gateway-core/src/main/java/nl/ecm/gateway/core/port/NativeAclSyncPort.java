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
}
