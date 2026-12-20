package nl.ecm.gateway.core.rbac;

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

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;

/**
 * Evaluates effective RBAC capabilities for any {@link GatewayPrincipal} on any {@link DavPath}
 * using top-down inheritance (matching FileNet P8 / NTFS), explicit inheritance breaks, configurable
 * {@link RoleDefinition} profiles, and strict {@code DENY}-wins precedence.
 */
@ApplicationScoped
public class EffectivePermissionEvaluator {

    @Inject
    AppStateStoreRegistry stateRegistry;

    /**
     * Resolves all active (local + inherited) ACL assignments for {@code targetPath}.
     */
    public List<AclAssignment> resolveEffectiveAssignments(DavPath targetPath) {
        return resolveEffectiveAssignments(stateRegistry.active(), targetPath);
    }

    public List<AclAssignment> resolveEffectiveAssignments(AppStateStore store, DavPath targetPath) {
        List<DavPath> chain = hierarchyFromTargetUpToBreak(store, targetPath);
        List<AclAssignment> combined = new ArrayList<>();
        Instant now = Instant.now();

        for (DavPath cursor : chain) {
            Optional<NodeAcl> aclOpt = store.findNodeAcl(cursor);
            if (aclOpt.isEmpty()) {
                continue;
            }
            NodeAcl acl = aclOpt.get();
            boolean isSelf = cursor.equals(targetPath);
            for (AclAssignment assignment : acl.localAssignments()) {
                if (assignment.isExpired(now)) {
                    continue;
                }
                combined.add(isSelf ? assignment : assignment.asInheritedFrom(cursor.value()));
            }
        }
        return List.copyOf(combined);
    }

    public EffectivePermissions evaluate(GatewayPrincipal principal, DavPath targetPath) {
        return evaluate(stateRegistry.active(), principal, targetPath);
    }

    public EffectivePermissions evaluate(AppStateStore store, GatewayPrincipal principal, DavPath targetPath) {
        List<AclAssignment> assignments = resolveEffectiveAssignments(store, targetPath);
        Map<String, RoleDefinition> roleIndex = new LinkedHashMap<>();
        for (RoleDefinition role : store.listRoles()) {
            roleIndex.put(role.roleId(), role);
        }

        Set<String> matchedRoles = new LinkedHashSet<>();
        EnumSet<EcmCapability> folderCaps = EnumSet.noneOf(EcmCapability.class);
        EnumSet<EcmCapability> docCaps = EnumSet.noneOf(EcmCapability.class);
        EnumSet<EcmCapability> denied = EnumSet.noneOf(EcmCapability.class);
        List<String> trace = new ArrayList<>();

        boolean hasAnyAcl = !assignments.isEmpty();
        if (!hasAnyAcl) {
            trace.add("Geen lokale of overgeërfde ACL-regels op pad '" + targetPath.value() + "'.");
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

        // When no node ACL is configured yet, fall back to global ISVD/AD group bindings on the Role Catalog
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

    private static List<DavPath> hierarchyFromTargetUpToBreak(AppStateStore store, DavPath targetPath) {
        List<DavPath> chain = new ArrayList<>();
        DavPath cursor = targetPath == null ? DavPath.ROOT : targetPath;
        int guard = 0;
        while (cursor != null && guard++ < 64) {
            chain.add(cursor);
            Optional<NodeAcl> acl = store.findNodeAcl(cursor);
            if (acl.isPresent() && !acl.get().inheritFromParent()) {
                break;
            }
            if (cursor.isRoot()) {
                break;
            }
            cursor = cursor.parent();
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
            return principal.userId().trim().toLowerCase(Locale.ROOT).equals(target);
        }
        return principal.hasAnyRoleOrGroup(List.of(assignment.grantee()));
    }
}
