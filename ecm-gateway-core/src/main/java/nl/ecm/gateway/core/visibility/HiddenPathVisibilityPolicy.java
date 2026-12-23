package nl.ecm.gateway.core.visibility;

import java.util.List;
import java.util.Locale;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NodeVisibilityPolicy;

/**
 * Hides configured system paths (e.g. {@code /CodeModules}, {@code /Preferences}, {@code /ClbTeamspaces})
 * and their descendants from regular users (case-insensitively) while allowing callers with
 * {@code gateway.visibility.bypass-roles} to access them.
 */
@ApplicationScoped
public class HiddenPathVisibilityPolicy implements NodeVisibilityPolicy {

    @Inject
    GatewayConfig config;

    @Override
    public boolean isPathVisible(GatewayPrincipal principal, DavPath path) {
        if (path == null || path.isRoot()) {
            return true;
        }
        if (principal != null && principal.hasAnyRoleOrGroup(config.visibility().bypassRoles())) {
            return true;
        }
        List<String> hidden = config.visibility().hiddenPaths();
        if (hidden == null || hidden.isEmpty()) {
            return true;
        }
        String lowerPath = path.value().toLowerCase(Locale.ROOT);
        for (String raw : hidden) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String lowerBlocked = DavPath.of(raw).value().toLowerCase(Locale.ROOT);
            if (lowerPath.equals(lowerBlocked) || lowerPath.startsWith(lowerBlocked + "/")) {
                return false;
            }
        }
        return true;
    }
}
