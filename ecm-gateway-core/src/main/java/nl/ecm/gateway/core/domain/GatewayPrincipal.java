package nl.ecm.gateway.core.domain;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Unified authenticated caller identity shared across WebDAV, WOPI, visibility filtering, and ECM backends.
 *
 * <p>Sensitive credentials ({@code delegatedPassword}, {@code bearerToken}) are intentionally excluded
 * from {@link #toString()}.
 */
public record GatewayPrincipal(
        String userId,
        String displayName,
        Set<String> roles,
        Set<String> groups,
        AuthType authType,
        String delegatedPassword,
        String bearerToken
) {

    public enum AuthType {
        SERVICE_ACCOUNT,
        BASIC_PASSTHROUGH,
        KEYCLOAK_OIDC,
        DEV_PERSONA
    }

    public GatewayPrincipal {
        userId = (userId == null || userId.isBlank()) ? "anonymous" : userId;
        displayName = (displayName == null || displayName.isBlank()) ? userId : displayName;
        roles = roles == null ? Set.of() : Set.copyOf(roles);
        groups = groups == null ? Set.of() : Set.copyOf(groups);
        authType = authType == null ? AuthType.SERVICE_ACCOUNT : authType;
    }

    public static GatewayPrincipal serviceAccount(String label) {
        String id = (label == null || label.isBlank()) ? "service-account" : label;
        return new GatewayPrincipal(id, id, Set.of(), Set.of(), AuthType.SERVICE_ACCOUNT, null, null);
    }

    public static GatewayPrincipal basic(String username, String password) {
        return new GatewayPrincipal(username, username, Set.of(), Set.of(), AuthType.BASIC_PASSTHROUGH, password, null);
    }

    public static GatewayPrincipal oidc(
            String userId,
            String displayName,
            Set<String> roles,
            Set<String> groups,
            String bearerToken
    ) {
        return new GatewayPrincipal(userId, displayName, roles, groups, AuthType.KEYCLOAK_OIDC, null, bearerToken);
    }

    public static GatewayPrincipal devPersona(
            String userId,
            String displayName,
            Set<String> roles,
            Set<String> groups
    ) {
        return new GatewayPrincipal(userId, displayName, roles, groups, AuthType.DEV_PERSONA, null, null);
    }

    public boolean isBasicPassthrough() {
        return authType == AuthType.BASIC_PASSTHROUGH;
    }

    public boolean isKeycloakOidc() {
        return authType == AuthType.KEYCLOAK_OIDC;
    }

    public boolean hasAnyRoleOrGroup(List<String> allowed) {
        if (allowed == null || allowed.isEmpty()) {
            return false;
        }
        for (String target : allowed) {
            if (target == null || target.isBlank()) {
                continue;
            }
            String norm = target.trim().toLowerCase(Locale.ROOT);
            for (String role : roles) {
                if (role.trim().toLowerCase(Locale.ROOT).equals(norm)) {
                    return true;
                }
            }
            for (String group : groups) {
                String gl = group.trim().toLowerCase(Locale.ROOT);
                if (gl.equals(norm) || gl.equals("/" + norm) || gl.startsWith("cn=" + norm + ",")) {
                    return true;
                }
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return "GatewayPrincipal[userId=" + userId + ", authType=" + authType + ", roles=" + roles + "]";
    }
}
