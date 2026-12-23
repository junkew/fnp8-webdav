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
        ANONYMOUS,
        SERVICE_ACCOUNT,
        BASIC_PASSTHROUGH,
        KEYCLOAK_OIDC,
        DEV_PERSONA
    }

    public GatewayPrincipal {
        userId = (userId == null || userId.isBlank()) ? "anonymous" : userId.trim();
        displayName = (displayName == null || displayName.isBlank()) ? userId : displayName.trim();
        roles = roles == null ? Set.of() : Set.copyOf(roles);
        groups = groups == null ? Set.of() : Set.copyOf(groups);
        // Fail-closed: never silently upgrade a missing authType to SERVICE_ACCOUNT
        authType = authType == null ? AuthType.ANONYMOUS : authType;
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
            String normTarget = normalizeGroupToken(target);
            String targetCn = extractCn(target);
            for (String role : roles) {
                if (matchesIdentifier(role, normTarget, targetCn)) {
                    return true;
                }
            }
            for (String group : groups) {
                if (matchesIdentifier(group, normTarget, targetCn)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean matchesIdentifier(String actual, String normTarget, String targetCn) {
        if (actual == null || actual.isBlank()) {
            return false;
        }
        String normActual = normalizeGroupToken(actual);
        if (normActual.isEmpty() || normTarget.isEmpty()) {
            return false;
        }
        if (normActual.equals(normTarget)) {
            return true;
        }
        // Prevent cross-OU / cross-domain CN collisions when BOTH identifiers are full LDAP DNs
        boolean actualIsDn = normActual.startsWith("cn=") && normActual.contains(",");
        boolean targetIsDn = normTarget.startsWith("cn=") && normTarget.contains(",");
        if (actualIsDn && targetIsDn) {
            return false;
        }
        String actualCn = extractCn(actual);
        return actualCn != null && !actualCn.isEmpty()
                && targetCn != null && !targetCn.isEmpty()
                && actualCn.equals(targetCn);
    }

    private static String normalizeGroupToken(String raw) {
        String s = raw.trim().toLowerCase(Locale.ROOT);
        while (s.startsWith("/")) {
            s = s.substring(1);
        }
        return s;
    }

    private static String extractCn(String raw) {
        String s = normalizeGroupToken(raw);
        if (s.startsWith("cn=")) {
            int comma = s.indexOf(',');
            String cn = comma > 3 ? s.substring(3, comma).trim() : s.substring(3).trim();
            return cn.isEmpty() ? null : cn;
        }
        if (s.contains("/")) {
            int lastSlash = s.lastIndexOf('/');
            String leaf = s.substring(lastSlash + 1).trim();
            return leaf.isEmpty() ? null : leaf;
        }
        return s.isEmpty() ? null : s;
    }

    @Override
    public String toString() {
        return "GatewayPrincipal[userId=" + userId + ", authType=" + authType + ", roles=" + roles + "]";
    }
}
