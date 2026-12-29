package nl.ecm.gateway.core.rbac;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;

/**
 * Evaluates effective RBAC capabilities for any {@link GatewayPrincipal} on any {@link DavPath}
 * using top-down inheritance (matching FileNet P8 / NTFS), explicit inheritance breaks, configurable
 * {@link RoleDefinition} profiles, and strict {@code DENY}-wins precedence.
 */
public class EffectivePermissionEvaluator {

    private static final Duration ROLE_CACHE_TTL = Duration.ofSeconds(30);

    private final AppStateStoreRegistry stateRegistry;

    public EffectivePermissionEvaluator() {
        this(null);
    }

    public EffectivePermissionEvaluator(AppStateStoreRegistry stateRegistry) {
        this.stateRegistry = stateRegistry;
    }

    private final Cache<String, Map<String, RoleDefinition>> roleIndexCache = Caffeine.newBuilder()
            .maximumSize(8)
            .expireAfterWrite(ROLE_CACHE_TTL)
            .build();

    /**
     * Invalidates the short-TTL role catalog cache immediately after role mutations
     * ({@code saveRole}, {@code deleteRole}, {@code resetDefaultRoles}).
     */
    public void invalidateRoleCache() {
        roleIndexCache.invalidateAll();
    }

    /**
     * Resolves all active (local + inherited) ACL assignments for {@code targetPath}.
     */
    public List<AclAssignment> resolveEffectiveAssignments(DavPath targetPath) {
        return resolveEffectiveAssignments(stateRegistry.active(), targetPath);
    }

    public List<AclAssignment> resolveEffectiveAssignments(AppStateStore store, DavPath targetPath) {
        return resolveHierarchy(store, targetPath).assignments();
    }

    private record ResolvedHierarchy(boolean aclNodeFoundOnChain, List<AclAssignment> assignments) {
    }

    private record ChainEntry(DavPath path, Optional<NodeAcl> acl, int hopsFromTarget) {
    }

    private static ResolvedHierarchy resolveHierarchy(AppStateStore store, DavPath targetPath) {
        List<ChainEntry> chain = hierarchyFromTargetUpToBreak(store, targetPath);
        List<AclAssignment> combined = new ArrayList<>();
        Instant now = Instant.now();
        boolean aclNodeFound = false;

        for (ChainEntry entry : chain) {
            if (entry.acl().isEmpty()) {
                continue;
            }
            aclNodeFound = true;
            NodeAcl acl = entry.acl().get();
            int hops = entry.hopsFromTarget();
            boolean isSelf = hops == 0;
            for (AclAssignment assignment : acl.localAssignments()) {
                if (assignment.isExpired(now)) {
                    continue;
                }
                if (!appliesAtDistance(assignment.inheritableDepth(), hops)) {
                    continue;
                }
                combined.add(isSelf ? assignment : assignment.asInheritedFrom(entry.path().value()));
            }
        }
        return new ResolvedHierarchy(aclNodeFound, List.copyOf(combined));
    }

    private static boolean appliesAtDistance(Integer inheritableDepth, int hopsFromTarget) {
        if (hopsFromTarget <= 0 || inheritableDepth == null) {
            return true;
        }
        if (inheritableDepth == 0) {
            return false;
        }
        if (inheritableDepth > 0) {
            return hopsFromTarget <= inheritableDepth;
        }
        return true; // -1 = entire subtree
    }

    public EffectivePermissions evaluate(GatewayPrincipal principal, DavPath targetPath) {
        return evaluate(stateRegistry.active(), principal, targetPath);
    }

    public EffectivePermissions evaluate(AppStateStore store, GatewayPrincipal principal, DavPath targetPath) {
        ResolvedHierarchy resolved = resolveHierarchy(store, targetPath);
        List<AclAssignment> assignments = resolved.assignments();
        Map<String, RoleDefinition> roleIndex = getCachedRoleIndex(store);

        Set<String> matchedRoles = new LinkedHashSet<>();
        EnumSet<EcmCapability> folderCaps = EnumSet.noneOf(EcmCapability.class);
        EnumSet<EcmCapability> docCaps = EnumSet.noneOf(EcmCapability.class);
        EnumSet<EcmCapability> denied = EnumSet.noneOf(EcmCapability.class);
        List<String> trace = new ArrayList<>();

        // Fail-closed: if ANY NodeAcl record exists on the chain (including a broken-inheritance
        // node with empty or expired localAssignments), do NOT fall back to global role bindings.
        boolean hasAnyAcl = resolved.aclNodeFoundOnChain();
        if (!hasAnyAcl) {
            trace.add("Geen lokale of overgeërfde ACL-regels op pad '" + targetPath.value() + "'.");
        } else if (assignments.isEmpty()) {
            trace.add("Expliciete ACL op pad/hiërarchie zonder actieve toekenningen (fail-closed: toegang geweigerd).");
        }

        for (AclAssignment assignment : assignments) {
            if (!matchesPrincipal(principal, assignment)) {
                continue;
            }
            RoleDefinition role = roleIndex.get(assignment.roleId());
            String sourceDesc = assignment.isInherited()
                    ? "overgeërfd van " + assignment.inheritedFrom()
                    : "lokaal op " + targetPath.value();

            if (role != null) {
                matchedRoles.add(role.roleId());
                for (EcmCapability cap : EcmCapability.values()) {
                    if (role.grantsFolder(cap)) {
                        folderCaps.add(cap);
                    }
                    if (role.grantsDocument(cap)) {
                        docCaps.add(cap);
                    }
                }
                trace.add(role.symbol() + " " + role.label() + " via " + assignment.grantee() + " (" + sourceDesc + ")");
            } else {
                trace.add("Onbekende rol '" + assignment.roleId() + "' genegeerd voor " + assignment.grantee());
            }

            for (EcmCapability extra : assignment.extraAllow()) {
                if (extra.appliesToFolder()) {
                    folderCaps.add(extra);
                }
                if (extra.appliesToDocument()) {
                    docCaps.add(extra);
                }
                trace.add("+ Extra toestemming " + extra.label() + " via " + assignment.grantee() + " (" + sourceDesc + ")");
            }
            for (EcmCapability block : assignment.explicitDeny()) {
                denied.add(block);
                trace.add("⛔ Expliciet geweigerd: " + block.label() + " via " + assignment.grantee() + " (" + sourceDesc + ")");
            }
        }

        // When no node ACL is configured anywhere on the hierarchy, fall back to global ISVD/AD bindings
        if (!hasAnyAcl) {
            for (RoleDefinition role : roleIndex.values()) {
                if (!role.boundGroups().isEmpty() && principal != null && principal.hasAnyRoleOrGroup(role.boundGroups())) {
                    matchedRoles.add(role.roleId());
                    for (EcmCapability cap : EcmCapability.values()) {
                        if (role.grantsFolder(cap)) {
                            folderCaps.add(cap);
                        }
                        if (role.grantsDocument(cap)) {
                            docCaps.add(cap);
                        }
                    }
                    trace.add(role.symbol() + " " + role.label() + " via globale ISVD/AD-groepskoppeling " + role.boundGroups());
                }
            }
        }

        // Strict DENY-wins precedence (matches IBM FileNet P8)
        folderCaps.removeAll(denied);
        docCaps.removeAll(denied);

        String userId = principal == null ? "anonymous" : principal.userId();
        return new EffectivePermissions(
                targetPath,
                userId,
                hasAnyAcl,
                List.copyOf(matchedRoles),
                folderCaps,
                docCaps,
                denied,
                trace
        );
    }

    private Map<String, RoleDefinition> getCachedRoleIndex(AppStateStore store) {
        String key = store.backendName() + "@" + System.identityHashCode(store);
        return roleIndexCache.get(key, k -> {
            Map<String, RoleDefinition> map = new LinkedHashMap<>();
            for (RoleDefinition role : store.listRoles()) {
                map.put(role.roleId(), role);
            }
            return Map.copyOf(map);
        });
    }

    private static List<ChainEntry> hierarchyFromTargetUpToBreak(AppStateStore store, DavPath targetPath) {
        List<DavPath> ancestorPaths = new ArrayList<>();
        DavPath cursor = targetPath == null ? DavPath.ROOT : targetPath;
        int guard = 0;
        while (cursor != null && guard++ < 64) {
            ancestorPaths.add(cursor);
            if (cursor.isRoot()) {
                break;
            }
            cursor = cursor.parent();
        }
        // Single batched lookup (WHERE node_path = ANY(?) on PostgreSQL) instead of 2*depth sequential queries
        Map<DavPath, NodeAcl> aclsByPath = store.findNodeAcls(ancestorPaths);
        List<ChainEntry> chain = new ArrayList<>(ancestorPaths.size());
        for (int hops = 0; hops < ancestorPaths.size(); hops++) {
            DavPath p = ancestorPaths.get(hops);
            Optional<NodeAcl> acl = Optional.ofNullable(aclsByPath.get(p));
            chain.add(new ChainEntry(p, acl, hops));
            if (acl.isPresent() && !acl.get().inheritFromParent()) {
                break;
            }
        }
        Collections.reverse(chain);
        return chain;
    }

    private static boolean matchesPrincipal(GatewayPrincipal principal, AclAssignment assignment) {
        if (principal == null) {
            return false;
        }
        String target = assignment.grantee().trim().toLowerCase(Locale.ROOT);
        if ("*".equals(target) || "#authenticated-users".equals(target) || "everyone".equals(target)) {
            return true;
        }
        if (assignment.granteeType() == AclAssignment.GranteeType.USER) {
            String actualFull = principal.userId().trim().toLowerCase(Locale.ROOT);
            if (actualFull.equals(target)) {
                return true;
            }
            String actualShort = normalizeUserShortName(actualFull);
            String targetShort = normalizeUserShortName(target);
            return !actualShort.isEmpty() && actualShort.equals(targetShort);
        }
        return principal.hasAnyRoleOrGroup(List.of(assignment.grantee()));
    }

    private static String normalizeUserShortName(String raw) {
        String s = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        if (s.startsWith("cn=")) {
            int comma = s.indexOf(',');
            s = comma > 3 ? s.substring(3, comma).trim() : s.substring(3).trim();
        }
        int at = s.indexOf('@');
        if (at > 0) {
            s = s.substring(0, at).trim();
        }
        int backslash = s.lastIndexOf('\\');
        if (backslash >= 0 && backslash < s.length() - 1) {
            s = s.substring(backslash + 1).trim();
        }
        return s;
    }
}
