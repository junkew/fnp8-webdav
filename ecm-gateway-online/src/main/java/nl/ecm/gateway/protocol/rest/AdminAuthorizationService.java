package nl.ecm.gateway.protocol.rest;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AclAuditEntry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.DepartmentScope;
import nl.ecm.gateway.protocol.http.VertxJsonBridge;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Shared enterprise admin authorization, delegated scope enforcement, native ACL port resolution,
 * and compliance audit recording used across all REST v1 admin handlers.
 */
@ApplicationScoped
public class AdminAuthorizationService {

    private static final Logger LOG = LoggerFactory.getLogger(AdminAuthorizationService.class);
    private static final Set<String> CENTRAL_ADMIN_TOKENS = Set.of(
            "p8admin", "p8admins", "ecm-admins", "ecm_admins", "ecm-admin", "ecm_admin", "role_admin", "admin"
    );

    public record AdminContext(
            boolean isCentralAdmin,
            boolean isDelegatedAdmin,
            Set<String> effectiveGroups,
            List<DepartmentScope> allowedScopes,
            boolean nativeSourceOfTruth
    ) {
        public Optional<DepartmentScope> findScopeForPath(DavPath path) {
            DepartmentScope best = null;
            for (DepartmentScope scope : allowedScopes) {
                if (scope.containsPath(path)) {
                    if (best == null || scope.rootPath().length() > best.rootPath().length()) {
                        best = scope;
                    }
                }
            }
            return Optional.ofNullable(best);
        }
    }

    private final AppStateStoreRegistry stateRegistry;
    private final RepositoryRegistry repositoryRegistry;
    private final Instance<NativeAclSyncPort> nativeAclSyncPorts;

    @Inject
    public AdminAuthorizationService(
            AppStateStoreRegistry stateRegistry,
            RepositoryRegistry repositoryRegistry,
            Instance<NativeAclSyncPort> nativeAclSyncPorts
    ) {
        this.stateRegistry = stateRegistry;
        this.repositoryRegistry = repositoryRegistry;
        this.nativeAclSyncPorts = nativeAclSyncPorts;
    }

    public AdminContext resolveAdminContext(GatewayPrincipal principal) {
        AppStateStore state = stateRegistry.active();
        Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
        Set<String> effectiveGroups = new LinkedHashSet<>();
        for (String g : principal.groups()) {
            String sn = extractShortGroupName(g);
            if (!sn.isBlank()) {
                effectiveGroups.add(sn);
            }
        }
        for (String r : principal.roles()) {
            String sn = extractShortGroupName(r);
            if (!sn.isBlank()) {
                effectiveGroups.add(sn);
            }
        }
        if (nativePort.isPresent() && principal.userId() != null && !principal.userId().isBlank()) {
            for (String g : nativePort.get().resolveUserGroups(principal, principal.userId())) {
                String sn = extractShortGroupName(g);
                if (!sn.isBlank()) {
                    effectiveGroups.add(sn);
                }
            }
        }

        boolean isCentral = !RuntimeMode.current().isProduction()
                && (principal.authType() == GatewayPrincipal.AuthType.SERVICE_ACCOUNT
                        || (principal.authType() == GatewayPrincipal.AuthType.DEV_PERSONA
                                && ("elwin".equalsIgnoreCase(principal.userId())
                                        || "admin".equalsIgnoreCase(principal.userId()))));
        if (!isCentral) {
            for (String g : effectiveGroups) {
                if (CENTRAL_ADMIN_TOKENS.contains(FileNetAccessMaskDecoder.normalizePrincipal(g))) {
                    isCentral = true;
                    break;
                }
            }
        }

        List<DepartmentScope> allScopes = state.listDepartmentScopes();
        List<DepartmentScope> allowedScopes;
        if (isCentral) {
            allowedScopes = allScopes;
        } else {
            Set<String> normGroups = new LinkedHashSet<>();
            for (String g : effectiveGroups) {
                normGroups.add(FileNetAccessMaskDecoder.normalizePrincipal(g));
            }
            normGroups.add(FileNetAccessMaskDecoder.normalizePrincipal(principal.userId()));
            allowedScopes = allScopes.stream()
                    .filter(s -> s.delegatedAdminGroups().stream()
                            .anyMatch(dg -> normGroups.contains(FileNetAccessMaskDecoder.normalizePrincipal(dg))))
                    .toList();
        }
        boolean isDelegated = !isCentral && !allowedScopes.isEmpty();
        return new AdminContext(isCentral, isDelegated, Set.copyOf(effectiveGroups), allowedScopes, nativePort.isPresent());
    }

    public void requireCentralAdmin(GatewayPrincipal principal, String message) {
        if (!resolveAdminContext(principal).isCentralAdmin()) {
            throw DavException.forbidden(message);
        }
    }

    public void requireAnyAdmin(GatewayPrincipal principal, String message) {
        requireAnyAdmin(resolveAdminContext(principal), message);
    }

    public void requireAnyAdmin(AdminContext adminCtx, String message) {
        if (!adminCtx.isCentralAdmin() && !adminCtx.isDelegatedAdmin()) {
            throw DavException.forbidden(message);
        }
    }

    public DepartmentScope enforceScopeAccess(AdminContext adminCtx, DavPath targetPath) {
        Optional<DepartmentScope> match = adminCtx.findScopeForPath(targetPath);
        if (adminCtx.isCentralAdmin()) {
            return match.orElse(null);
        }
        return match.orElseThrow(() -> DavException.forbidden(
                "Geen beheerrechten op map '" + targetPath.value()
                        + "'. Je bent geen centrale ECM-beheerder en deze map valt buiten je toegewezen afdelings-scope."));
    }

    public void enforceDualPathWriteAcl(
            GatewayPrincipal principal,
            AdminContext adminCtx,
            JsonObject nativeAcl,
            DavPath path
    ) {
        if (principal.isBasicPassthrough() || adminCtx.isCentralAdmin()) {
            return;
        }
        boolean isFolder = !"Document".equalsIgnoreCase(nativeAcl.getString("objectType", "Folder"));
        JsonObject eval = VertxJsonBridge.toVertx(FileNetAccessMaskDecoder.evaluateEffectiveMask(
                VertxJsonBridge.toJackson(nativeAcl.getJsonArray("permissions", new JsonArray())),
                isFolder,
                principal.userId(),
                adminCtx.effectiveGroups(),
                nativeAcl.getString("owner", ""),
                nativeAcl.getString("creator", "")
        ));
        if (!Boolean.TRUE.equals(eval.getBoolean("hasWriteAcl", false))) {
            throw DavException.forbidden(
                    "Geen FileNet WRITE_ACL recht op '" + path.value()
                            + "' voor OIDC-gebruiker '" + principal.userId() + "'.");
        }
    }

    public Optional<NativeAclSyncPort> findActiveNativeAclPort() {
        String activeBackend = repositoryRegistry.active().backendName();
        for (NativeAclSyncPort port : nativeAclSyncPorts) {
            if (port.backendName().equalsIgnoreCase(activeBackend)) {
                return Optional.of(port);
            }
        }
        return Optional.empty();
    }

    public void recordAudit(
            GatewayPrincipal principal,
            String action,
            String path,
            String scopeId,
            String reason,
            String summary,
            JsonObject beforeState,
            JsonObject afterState
    ) {
        AclAuditEntry entry = new AclAuditEntry(
                null,
                Instant.now(),
                principal.userId(),
                principal.authType().name(),
                action,
                path,
                scopeId,
                reason,
                summary,
                VertxJsonBridge.toJackson(beforeState),
                VertxJsonBridge.toJackson(afterState)
        );
        stateRegistry.active().appendAclAudit(entry);
        LOG.info("ACL_AUDIT action={} actor={} auth={} path={} scope={} reason={} summary={}",
                entry.action(), entry.actor(), entry.authMode(), entry.path(),
                entry.scopeId(), entry.reason(), entry.summary());
    }

    public static String extractShortGroupName(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.regionMatches(true, 0, "cn=", 0, 3)) {
            int comma = s.indexOf(',');
            return (comma > 3 ? s.substring(3, comma) : s.substring(3)).trim();
        }
        if (s.startsWith("/") && s.length() > 1) {
            int slash = s.lastIndexOf('/');
            return s.substring(slash + 1).trim();
        }
        return s;
    }

    public static String normalizeGroupKey(String shortName) {
        return extractShortGroupName(shortName).toLowerCase(Locale.ROOT);
    }

    public static boolean isPathWithinSubtree(String path, String rootPath) {
        if ("/".equals(rootPath)) {
            return true;
        }
        return path.equals(rootPath) || path.startsWith(rootPath + "/");
    }

    public static Set<String> parseStringSet(JsonArray arr) {
        Set<String> set = new LinkedHashSet<>();
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                String v = arr.getString(i);
                if (v != null && !v.isBlank()) {
                    set.add(v.trim());
                }
            }
        }
        return set;
    }
}
