package nl.fnp8.webdav.wopi;

import java.util.Set;

/**
 * Authenticated WOPI user identity with resolved roles/ISVD groups and effective write capability.
 */
public record WopiPrincipal(
        String userId,
        String displayName,
        Set<String> roles,
        Set<String> groups,
        boolean canWrite,
        String authSource
) {
    public WopiPrincipal {
        roles = roles == null ? Set.of() : Set.copyOf(roles);
        groups = groups == null ? Set.of() : Set.copyOf(groups);
    }
}
