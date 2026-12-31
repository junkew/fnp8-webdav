package nl.ecm.gateway.core.visibility;

import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NodeVisibilityPolicy;

/**
 * Hides noisy OS metadata junk files ({@code .DS_Store}, {@code ._*}, {@code Thumbs.db},
 * {@code desktop.ini}, KDE {@code .directory}) across all ECM backends and marks them as silent
 * no-ops for {@code PUT}/{@code DELETE}.
 *
 * <p>Intentionally does NOT absorb Linux atomic-save temp files such as GNOME
 * {@code .goutputstream-*} so GTK/Nautilus save-then-{@code MOVE} workflows never lose data.
 */
public class OsJunkVisibilityPolicy implements NodeVisibilityPolicy {

    private final GatewayConfig config;

    public OsJunkVisibilityPolicy(GatewayConfig config) {
        this.config = config;
    }

    @Override
    public boolean isPathVisible(GatewayPrincipal principal, DavPath path) {
        return !isSilentJunkPath(path);
    }

    @Override
    public boolean isSilentJunkPath(DavPath path) {
        if (!config.visibility().hideOsJunkFiles() || path == null || path.isRoot()) {
            return false;
        }
        String name = path.name();
        return ".DS_Store".equals(name)
                || name.startsWith("._")
                || "Thumbs.db".equalsIgnoreCase(name)
                || "desktop.ini".equalsIgnoreCase(name)
                || ".directory".equals(name);
    }
}
