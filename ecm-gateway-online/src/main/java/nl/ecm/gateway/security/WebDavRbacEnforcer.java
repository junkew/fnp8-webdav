package nl.ecm.gateway.security;

import java.util.Optional;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.service.FilteringDavRepository;

/**
 * Capability-based RBAC enforcer for WebDAV methods implementing Separation of Duties (e.g.
 * {@code viewer_meta} may {@code PROPFIND} metadata but is denied {@code GET} content,
 * {@code functional_admin} may manage folders but never read document content, and
 * {@code administrator}/{@code technical_admin} have zero content access).
 */
@ApplicationScoped
public class WebDavRbacEnforcer {

    @Inject
    GatewayConfig config;

    @Inject
    EffectivePermissionEvaluator evaluator;

    private volatile Boolean enforceOverride;

    public void setEnforceOverride(Boolean override) {
        this.enforceOverride = override;
    }

    public boolean isEnforced() {
        return enforceOverride != null ? enforceOverride : config.rbac().enforce();
    }

    public void enforce(
            HttpMethod method,
            GatewayPrincipal principal,
            DavPath path,
            FilteringDavRepository repo
    ) {
        if (!isEnforced() || method == HttpMethod.OPTIONS) {
            return;
        }
        EffectivePermissions perms = evaluator.evaluate(principal, path);
        if (!perms.aclConfiguredOnHierarchy() && !config.rbac().denyByDefault()) {
            return;
        }

        Optional<DavNode> existing = repo.find(principal, path);
        boolean isFolder = existing.map(DavNode::isCollection)
                .orElse(method == HttpMethod.MKCOL || path.isRoot());

        EcmCapability required = requiredCapability(method, isFolder);
        if (required == null) {
            return;
        }
        if (!perms.allows(required, isFolder)) {
            throw DavException.forbidden(
                    "Toegang geweigerd (" + method.name() + "): vereiste bevoegdheid '" + required.label()
                            + "' (" + required.name() + ") ontbreekt voor '" + perms.userId()
                            + "' op '" + path.value() + "'."
            );
        }
    }

    private static EcmCapability requiredCapability(HttpMethod method, boolean isFolder) {
        String name = method.name();
        return switch (name) {
            case "PROPFIND", "HEAD", "REPORT" -> EcmCapability.NODE_VIEW_META;
            case "GET" -> isFolder ? EcmCapability.NODE_VIEW_META : EcmCapability.CONTENT_READ;
            case "PUT", "LOCK", "UNLOCK", "CHECKOUT", "CHECKIN", "UNCHECKOUT" -> EcmCapability.DOC_CHECKOUT_CHECKIN;
            case "MKCOL", "MOVE", "COPY" -> EcmCapability.NODE_MOVE_COPY;
            case "PROPPATCH" -> EcmCapability.BULK_METADATA_EDIT;
            case "DELETE" -> EcmCapability.NODE_TRASH_RESTORE;
            default -> null;
        };
    }
}
