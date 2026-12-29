package nl.ecm.gateway.core.visibility;

import java.util.Map;

import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NodeVisibilityPolicy;

/**
 * Hides ECM folders/nodes marked by a boolean hidden property (such as FileNet P8
 * {@code IsHiddenContainer=true} on {@code /CodeModules}), unless the caller holds one of
 * {@code gateway.visibility.bypass-roles}.
 */
public class HiddenContainerPropertyPolicy implements NodeVisibilityPolicy {

    private final GatewayConfig config;

    public HiddenContainerPropertyPolicy(GatewayConfig config) {
        this.config = config;
    }

    @Override
    public boolean isNodeVisible(GatewayPrincipal principal, DavNode node) {
        if (!config.visibility().hideHiddenContainers() || node == null || node.path().isRoot()) {
            return true;
        }
        if (principal != null && principal.hasAnyRoleOrGroup(config.visibility().bypassRoles())) {
            return true;
        }
        String propName = config.visibility().hiddenPropertyName();
        if (propName == null || propName.isBlank()) {
            return true;
        }
        for (Map.Entry<DavPropertyName, String> entry : node.customProperties().entrySet()) {
            if (propName.equalsIgnoreCase(entry.getKey().localName())
                    && "true".equalsIgnoreCase(entry.getValue())) {
                return false;
            }
        }
        return true;
    }
}
