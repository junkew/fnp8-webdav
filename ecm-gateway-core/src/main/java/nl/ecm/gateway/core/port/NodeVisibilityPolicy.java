package nl.ecm.gateway.core.port;

import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Specification / Policy Port deciding whether an ECM node or path is visible to a given caller.
 *
 * <p>All CDI {@code NodeVisibilityPolicy} beans are evaluated by {@code FilteringDavRepository}
 * transparently for both WebDAV and WOPI.
 */
public interface NodeVisibilityPolicy {

    /**
     * Fast pre-check evaluated using only {@code path} before calling the underlying ECM backend.
     * Returning {@code false} hides the path (e.g. OS junk files or excluded system folders like {@code /CodeModules}).
     */
    default boolean isPathVisible(GatewayPrincipal principal, DavPath path) {
        return true;
    }

    /**
     * Node-level check evaluated after fetching metadata from the ECM backend (e.g. FileNet {@code IsHiddenContainer=true}).
     */
    default boolean isNodeVisible(GatewayPrincipal principal, DavNode node) {
        return isPathVisible(principal, node.path());
    }

    /**
     * Whether {@code PUT} / {@code DELETE} to a hidden OS-junk path should be silently acknowledged
     * (no-op) so Windows Explorer / macOS Finder do not abort copy operations.
     */
    default boolean isSilentJunkPath(DavPath path) {
        return false;
    }
}
