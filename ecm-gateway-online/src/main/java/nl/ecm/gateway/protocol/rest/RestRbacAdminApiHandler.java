package nl.ecm.gateway.protocol.rest;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.search.EcmOpenSearchIndexer;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AclAuditEntry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.DepartmentScope;
import nl.ecm.gateway.core.state.UserFavorite;
import nl.ecm.gateway.core.state.UserSubscription;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * REST/JSON v1 handlers for configurable RBAC Roles, Capabilities, Node ACLs, Effective Permission
 * Simulation ("Test as user..."), and Per-User Favorites/Subscriptions (Filesystem or PostgreSQL).
 */
@ApplicationScoped
public class RestRbacAdminApiHandler {

    private static final Logger LOG = LoggerFactory.getLogger(RestRbacAdminApiHandler.class);
    private static final Set<String> CENTRAL_ADMIN_TOKENS = Set.of(
            "p8admin", "p8admins", "ecm-admins", "ecm_admins", "ecm-admin", "ecm_admin", "role_admin", "admin"
    );

    private record AdminContext(
            boolean isCentralAdmin,
            boolean isDelegatedAdmin,
            Set<String> effectiveGroups,
            List<DepartmentScope> allowedScopes,
            boolean nativeSourceOfTruth
    ) {
        Optional<DepartmentScope> findScopeForPath(DavPath path) {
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

    @Inject
    AppStateStoreRegistry stateRegistry;

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    EffectivePermissionEvaluator evaluator;

    @Inject
    Instance<NativeAclSyncPort> nativeAclSyncPorts;

    @Inject
    ContentDownloadRateLimiter contentDownloadRateLimiter;

    @Inject
    EcmOpenSearchIndexer openSearchIndexer;

    public void listCapabilities(RoutingContext ctx, GatewayPrincipal principal) {
        JsonArray groups = new JsonArray();
        int fileNetNativeCount = 0;
        int gatewayPolicyCount = 0;
        for (EcmCapability.CapabilityGroup group : EcmCapability.CapabilityGroup.values()) {
            JsonArray caps = new JsonArray();
            for (EcmCapability cap : EcmCapability.values()) {
                if (cap.group() == group) {
                    if (cap.isFileNetNative()) {
                        fileNetNativeCount++;
                    } else {
                        gatewayPolicyCount++;
                    }
                    caps.add(new JsonObject()
                            .put("id", cap.name())
                            .put("label", cap.label())
                            .put("description", cap.description())
                            .put("layer", cap.layer().name())
                            .put("layerLabel", cap.layer().label())
                            .put("fileNetNative", cap.isFileNetNative())
                            .put("fileNetRightsSummary", cap.fileNetRightsSummary())
                            .put("appliesToFolder", cap.appliesToFolder())
                            .put("appliesToDocument", cap.appliesToDocument())
                            .put("fileNetAccessMask", cap.fileNetAccessMask())
                            .put("decodedMask", FileNetAccessMaskDecoder.decode(
                                    cap.fileNetAccessMask(), cap.appliesToFolder() && !cap.appliesToDocument())));
                }
            }
            groups.add(new JsonObject()
                    .put("id", group.name())
                    .put("label", group.label())
                    .put("icon", group.icon())
                    .put("capabilities", caps));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("totalCapabilities", EcmCapability.values().length)
                .put("fileNetNativeCount", fileNetNativeCount)
                .put("gatewayPolicyCount", gatewayPolicyCount)
                .put("fileNetBits", FileNetAccessMaskDecoder.allBitsJson())
                .put("groups", groups));
    }

    public void getAdminContext(RoutingContext ctx, GatewayPrincipal principal) {
        AdminContext adminCtx = resolveAdminContext(principal);
        AppStateStore state = stateRegistry.active();
        JsonArray groupsArr = new JsonArray();
        adminCtx.effectiveGroups().forEach(groupsArr::add);
        JsonArray scopesArr = new JsonArray();
        adminCtx.allowedScopes().forEach(s -> scopesArr.add(s.toJson()));
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("userId", principal.userId())
                .put("displayName", principal.displayName())
                .put("authType", principal.authType().name())
                .put("backend", repositoryRegistry.active().backendName())
                .put("stateBackend", state.backendName())
                .put("nativeSourceOfTruth", adminCtx.nativeSourceOfTruth())
                .put("isCentralAdmin", adminCtx.isCentralAdmin())
                .put("isDelegatedAdmin", adminCtx.isDelegatedAdmin())
                .put("canManageRoles", adminCtx.isCentralAdmin())
                .put("canManageScopes", adminCtx.isCentralAdmin())
                .put("effectiveGroups", groupsArr)
                .put("allowedScopes", scopesArr));
    }

    public void listRoles(RoutingContext ctx, GatewayPrincipal principal) {
        AppStateStore state = stateRegistry.active();
        JsonArray arr = new JsonArray();
        for (RoleDefinition role : state.listRoles()) {
            arr.add(role.toJson());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("stateBackend", state.backendName())
                .put("roles", arr));
    }

    /**
     * Unified Group Directory &amp; Governance Overview ({@code GET /api/v1/directory/groups}):
     * merges live ECM/ISVD LDAP groups, role-bound groups, folder ACL group assignments, and the
     * active caller's OIDC/JWT groups into one canonical overview with status &amp; DLP limits.
     */
    public void listDirectoryGroups(RoutingContext ctx, GatewayPrincipal principal) {
        requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen de groepsdirectory raadplegen.");
        String q = ctx.request().getParam("q");
        String query = q == null ? "" : q.trim();
        String queryLower = query.toLowerCase(Locale.ROOT);
        String rawRootPath = ctx.request().getParam("rootPath");
        String rootPath = (rawRootPath == null || rawRootPath.isBlank()) ? "/" : DavPath.of(rawRootPath).value();
        String rawPrefixes = ctx.request().getParam("prefix");
        List<String> prefixFilters = parseCommaListLower(rawPrefixes);
        String statusFilter = Optional.ofNullable(ctx.request().getParam("status"))
                .orElse("ALL").trim().toUpperCase(Locale.ROOT);
        boolean onlySubtreeUsed = "true".equalsIgnoreCase(ctx.request().getParam("onlySubtreeUsed"));
        int offset = RestContentApiHandler.parseIntParam(ctx, "offset", 0, 0, 100_000);
        int limit = RestContentApiHandler.parseIntParam(ctx, "limit", 100, 1, 500);

        AppStateStore state = stateRegistry.active();
        List<RoleDefinition> allRoles = state.listRoles();
        Map<String, RoleDefinition> rolesById = new LinkedHashMap<>();
        for (RoleDefinition r : allRoles) {
            rolesById.put(r.roleId(), r);
        }

        final class GroupBucket {
            final String key;
            String shortName;
            String displayName;
            String distinguishedName;
            String realm;
            boolean inDirectory;
            boolean usedInSubtree;
            final Set<String> rawNames = new LinkedHashSet<>();
            final Set<String> sources = new LinkedHashSet<>();
            final Map<String, RoleDefinition> boundRoles = new LinkedHashMap<>();
            final List<JsonObject> aclPaths = new ArrayList<>();

            GroupBucket(String key, String shortName) {
                this.key = key;
                this.shortName = shortName;
                this.displayName = shortName;
            }
        }

        Map<String, GroupBucket> buckets = new LinkedHashMap<>();

        // 1. Live ECM / IBM ISVD LDAP directory groups (via FileNet Realm when available)
        Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
        boolean directoryQueried = false;
        String directoryRealm = null;
        if (nativePort.isPresent()) {
            int fetchLimit = query.isEmpty() ? Math.min(Math.max(limit + offset, 200), 500) : Math.min(Math.max(limit, 50), 200);
            List<JsonObject> liveGroups = nativePort.get().searchDirectoryGroups(principal, query, fetchLimit);
            if (!liveGroups.isEmpty()) {
                directoryQueried = true;
            }
            for (JsonObject g : liveGroups) {
                String sn = g.getString("shortName", "");
                if (sn.isBlank()) {
                    continue;
                }
                String key = normalizeGroupKey(sn);
                GroupBucket b = buckets.computeIfAbsent(key, k -> new GroupBucket(k, sn));
                b.shortName = sn;
                b.displayName = g.getString("displayName", sn);
                String dn = g.getString("distinguishedName");
                if (dn != null && !dn.isBlank()) {
                    b.distinguishedName = dn;
                    b.rawNames.add(dn);
                }
                b.rawNames.add(sn);
                String realm = g.getString("realm");
                if (realm != null && !realm.isBlank()) {
                    b.realm = realm;
                    directoryRealm = realm;
                }
                b.inDirectory = true;
                b.sources.add("FILENET_ISVD");
            }
        }

        // 2. Role catalog bindings (boundGroups)
        for (RoleDefinition role : allRoles) {
            for (String raw : role.boundGroups()) {
                if (raw == null || raw.isBlank()) {
                    continue;
                }
                String sn = extractShortGroupName(raw);
                String key = normalizeGroupKey(sn);
                GroupBucket b = buckets.computeIfAbsent(key, k -> new GroupBucket(k, sn));
                b.rawNames.add(raw.trim());
                if (b.distinguishedName == null && raw.contains("=")) {
                    b.distinguishedName = raw.trim();
                }
                b.sources.add("ROLE_BINDING");
                b.boundRoles.put(role.roleId(), role);
            }
        }

        // 3. Explicit folder/node ACL assignments
        for (NodeAcl acl : state.listNodeAcls()) {
            boolean pathInSubtree = isPathWithinSubtree(acl.path().value(), rootPath);
            for (AclAssignment a : acl.localAssignments()) {
                if (a.granteeType() != AclAssignment.GranteeType.GROUP || a.grantee() == null || a.grantee().isBlank()) {
                    continue;
                }
                String sn = extractShortGroupName(a.grantee());
                String key = normalizeGroupKey(sn);
                GroupBucket b = buckets.computeIfAbsent(key, k -> new GroupBucket(k, sn));
                b.rawNames.add(a.grantee().trim());
                if (b.distinguishedName == null && a.grantee().contains("=")) {
                    b.distinguishedName = a.grantee().trim();
                }
                b.sources.add("NODE_ACL");
                if (pathInSubtree) {
                    b.usedInSubtree = true;
                }
                RoleDefinition role = rolesById.get(a.roleId());
                JsonArray denyArr = new JsonArray();
                for (EcmCapability cap : a.explicitDeny()) {
                    denyArr.add(cap.name());
                }
                b.aclPaths.add(new JsonObject()
                        .put("path", acl.path().value())
                        .put("inSubtree", pathInSubtree)
                        .put("roleId", a.roleId())
                        .put("roleLabel", role != null ? role.label() : a.roleId())
                        .put("roleSymbol", role != null ? role.symbol() : "●")
                        .put("roleColor", role != null ? role.color() : "#64748b")
                        .put("explicitDeny", denyArr));
            }
        }

        // 4. Active user's live OIDC/JWT groups
        for (String raw : principal.groups()) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String sn = extractShortGroupName(raw);
            String key = normalizeGroupKey(sn);
            GroupBucket b = buckets.computeIfAbsent(key, k -> new GroupBucket(k, sn));
            b.rawNames.add(raw.trim());
            b.sources.add("CURRENT_USER_JWT");
        }

        boolean finalDirQueried = directoryQueried;
        List<GroupBucket> matching = buckets.values().stream()
                .filter(b -> queryLower.isEmpty()
                        || b.shortName.toLowerCase(Locale.ROOT).contains(queryLower)
                        || b.displayName.toLowerCase(Locale.ROOT).contains(queryLower)
                        || (b.distinguishedName != null && b.distinguishedName.toLowerCase(Locale.ROOT).contains(queryLower))
                        || b.boundRoles.values().stream().anyMatch(r -> r.label().toLowerCase(Locale.ROOT).contains(queryLower)))
                .filter(b -> prefixFilters.isEmpty() || matchesAnyPrefix(b.shortName, prefixFilters) || b.usedInSubtree)
                .filter(b -> !onlySubtreeUsed || b.usedInSubtree)
                .sorted(Comparator.comparing((GroupBucket b) -> !b.usedInSubtree)
                        .thenComparing(b -> !b.inDirectory)
                        .thenComparing(b -> b.boundRoles.isEmpty() && b.aclPaths.isEmpty())
                        .thenComparing(b -> b.shortName.toLowerCase(Locale.ROOT)))
                .toList();

        int activeCount = 0;
        int unmappedCount = 0;
        int configOnlyCount = 0;
        int subtreeUsedCount = 0;
        List<GroupBucket> statusFiltered = new ArrayList<>();
        for (GroupBucket b : matching) {
            boolean hasMapping = !b.boundRoles.isEmpty() || !b.aclPaths.isEmpty();
            String status;
            if (hasMapping && (!finalDirQueried || b.inDirectory)) {
                status = "ACTIVE";
                activeCount++;
            } else if (!hasMapping) {
                status = "UNMAPPED";
                unmappedCount++;
            } else {
                status = "CONFIG_ONLY";
                configOnlyCount++;
            }
            if (b.usedInSubtree) {
                subtreeUsedCount++;
            }
            if ("ALL".equals(statusFilter) || status.equals(statusFilter)) {
                statusFiltered.add(b);
            }
        }

        int totalBeforePagination = statusFiltered.size();
        int fromIdx = Math.min(offset, totalBeforePagination);
        int toIdx = Math.min(fromIdx + limit, totalBeforePagination);
        List<GroupBucket> page = statusFiltered.subList(fromIdx, toIdx);

        JsonArray out = new JsonArray();
        for (GroupBucket b : page) {
            boolean hasMapping = !b.boundRoles.isEmpty() || !b.aclPaths.isEmpty();
            String status = hasMapping && (!finalDirQueried || b.inDirectory)
                    ? "ACTIVE"
                    : (!hasMapping ? "UNMAPPED" : "CONFIG_ONLY");

            int maxDownloadLimit = 0;
            JsonArray roleArr = new JsonArray();
            for (RoleDefinition r : b.boundRoles.values()) {
                maxDownloadLimit = Math.max(maxDownloadLimit, r.contentDownloadRateLimitPerMin());
                roleArr.add(new JsonObject()
                        .put("roleId", r.roleId())
                        .put("label", r.label())
                        .put("shortCode", r.shortCode())
                        .put("symbol", r.symbol())
                        .put("color", r.color())
                        .put("contentDownloadRateLimitPerMin", r.contentDownloadRateLimitPerMin()));
            }
            for (JsonObject aclObj : b.aclPaths) {
                RoleDefinition r = rolesById.get(aclObj.getString("roleId"));
                if (r != null) {
                    maxDownloadLimit = Math.max(maxDownloadLimit, r.contentDownloadRateLimitPerMin());
                }
            }

            JsonArray srcArr = new JsonArray();
            b.sources.forEach(srcArr::add);
            JsonArray rawArr = new JsonArray();
            b.rawNames.forEach(rawArr::add);
            JsonArray aclArr = new JsonArray();
            b.aclPaths.forEach(aclArr::add);

            out.add(new JsonObject()
                    .put("shortName", b.shortName)
                    .put("displayName", b.displayName)
                    .put("distinguishedName", b.distinguishedName)
                    .put("realm", b.realm)
                    .put("inDirectory", b.inDirectory)
                    .put("usedInSubtree", b.usedInSubtree)
                    .put("status", status)
                    .put("sources", srcArr)
                    .put("rawNames", rawArr)
                    .put("boundRoles", roleArr)
                    .put("aclPaths", aclArr)
                    .put("effectiveDownloadLimitPerMin", maxDownloadLimit));
        }

        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("backend", repositoryRegistry.active().backendName())
                .put("stateBackend", state.backendName())
                .put("directoryConnected", directoryQueried)
                .put("directoryRealm", directoryRealm)
                .put("rootPath", rootPath)
                .put("offset", offset)
                .put("limit", limit)
                .put("totalBeforePagination", totalBeforePagination)
                .put("hasMore", toIdx < totalBeforePagination)
                .put("totalGroups", matching.size())
                .put("activeGroups", activeCount)
                .put("unmappedGroups", unmappedCount)
                .put("configOnlyGroups", configOnlyCount)
                .put("subtreeUsedGroups", subtreeUsedCount)
                .put("groups", out));
    }

    /**
     * Unified live directory user listing combining:
     * <ol>
     *   <li>Live FileNet/ISVD LDAP users via {@link NativeAclSyncPort#searchDirectoryUsers}</li>
     *   <li>Users directly referenced in folder ACL assignments</li>
     *   <li>The currently authenticated caller</li>
     * </ol>
     */
    public void listDirectoryUsers(RoutingContext ctx, GatewayPrincipal principal) {
        requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen de gebruikersdirectory raadplegen.");
        String query = Optional.ofNullable(ctx.request().getParam("q")).orElse("").trim();
        String queryLower = query.toLowerCase(Locale.ROOT);
        int limit = RestContentApiHandler.parseIntParam(ctx, "limit", 200, 1, 500);

        AppStateStore state = stateRegistry.active();
        List<RoleDefinition> allRoles = state.listRoles();
        Map<String, RoleDefinition> rolesById = new LinkedHashMap<>();
        for (RoleDefinition r : allRoles) {
            rolesById.put(r.roleId(), r);
        }

        class UserBucket {
            String shortName;
            String displayName;
            String distinguishedName;
            String email;
            String realm;
            boolean inDirectory;
            final Set<String> sources = new LinkedHashSet<>();
            final List<JsonObject> aclPaths = new ArrayList<>();

            UserBucket(String shortName) {
                this.shortName = shortName;
                this.displayName = shortName;
            }
        }

        Map<String, UserBucket> buckets = new LinkedHashMap<>();
        Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
        boolean directoryQueried = false;
        String directoryRealm = null;

        // 1. Live directory users from FileNet P8 / ISVD realm (passes query server-side for 20k+ user scale)
        if (nativePort.isPresent()) {
            int fetchLimit = query.isEmpty() ? Math.min(limit, 50) : Math.min(Math.max(limit, 25), 200);
            List<JsonObject> liveUsers = nativePort.get().searchDirectoryUsers(principal, query, fetchLimit);
            if (!liveUsers.isEmpty()) {
                directoryQueried = true;
            }
            for (JsonObject u : liveUsers) {
                String sn = u.getString("shortName", "").trim();
                if (sn.isEmpty()) {
                    continue;
                }
                String key = sn.toLowerCase(Locale.ROOT);
                UserBucket b = buckets.computeIfAbsent(key, k -> new UserBucket(sn));
                b.shortName = sn;
                b.displayName = u.getString("displayName", sn);
                b.distinguishedName = u.getString("distinguishedName");
                b.email = u.getString("email");
                b.realm = u.getString("realm");
                if (directoryRealm == null && b.realm != null) {
                    directoryRealm = b.realm;
                }
                b.inDirectory = true;
                b.sources.add("FILENET_ISVD");
            }
        }

        // 2. Explicit user ACL assignments
        for (NodeAcl acl : state.listNodeAcls()) {
            for (AclAssignment a : acl.localAssignments()) {
                if (a.granteeType() != AclAssignment.GranteeType.USER || a.grantee() == null || a.grantee().isBlank()) {
                    continue;
                }
                String sn = a.grantee().trim();
                String key = sn.toLowerCase(Locale.ROOT);
                UserBucket b = buckets.computeIfAbsent(key, k -> new UserBucket(sn));
                b.sources.add("NODE_ACL");
                RoleDefinition role = rolesById.get(a.roleId());
                b.aclPaths.add(new JsonObject()
                        .put("path", acl.path().value())
                        .put("roleId", a.roleId())
                        .put("roleLabel", role != null ? role.label() : a.roleId()));
            }
        }

        // 3. Currently authenticated caller
        if (principal.userId() != null && !principal.userId().isBlank()) {
            String sn = principal.userId().trim();
            UserBucket b = buckets.computeIfAbsent(sn.toLowerCase(Locale.ROOT), k -> new UserBucket(sn));
            if (b.displayName.equals(sn) && principal.displayName() != null && !principal.displayName().isBlank()) {
                b.displayName = principal.displayName();
            }
            b.sources.add("CURRENT_USER");
        }

        List<UserBucket> filtered = buckets.values().stream()
                .filter(b -> queryLower.isEmpty()
                        || b.shortName.toLowerCase(Locale.ROOT).contains(queryLower)
                        || b.displayName.toLowerCase(Locale.ROOT).contains(queryLower)
                        || (b.distinguishedName != null && b.distinguishedName.toLowerCase(Locale.ROOT).contains(queryLower))
                        || (b.email != null && b.email.toLowerCase(Locale.ROOT).contains(queryLower)))
                .sorted(Comparator.comparing((UserBucket b) -> !b.inDirectory)
                        .thenComparing(b -> b.shortName.toLowerCase(Locale.ROOT)))
                .limit(limit)
                .toList();

        JsonArray out = new JsonArray();
        for (UserBucket b : filtered) {
            JsonArray srcArr = new JsonArray();
            b.sources.forEach(srcArr::add);
            JsonArray aclArr = new JsonArray();
            b.aclPaths.forEach(aclArr::add);
            out.add(new JsonObject()
                    .put("shortName", b.shortName)
                    .put("displayName", b.displayName)
                    .put("distinguishedName", b.distinguishedName)
                    .put("email", b.email)
                    .put("realm", b.realm)
                    .put("inDirectory", b.inDirectory)
                    .put("sources", srcArr)
                    .put("aclPaths", aclArr));
        }

        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("backend", repositoryRegistry.active().backendName())
                .put("stateBackend", state.backendName())
                .put("directoryConnected", directoryQueried)
                .put("directoryRealm", directoryRealm)
                .put("totalUsers", out.size())
                .put("users", out));
    }

    public void saveRole(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen rol-sjablonen wijzigen.");
        String pathRoleId = ctx.pathParam("roleId");
        JsonObject merged = body.copy();
        if (pathRoleId != null && !pathRoleId.isBlank()) {
            merged.put("roleId", pathRoleId.trim());
        }
        RoleDefinition saved = stateRegistry.active().saveRole(RoleDefinition.fromJson(merged));
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("role", saved.toJson()));
    }

    public void deleteRole(RoutingContext ctx, GatewayPrincipal principal) {
        requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen rol-sjablonen verwijderen.");
        String roleId = ctx.pathParam("roleId");
        boolean deleted = stateRegistry.active().deleteRole(roleId);
        RestApiRouterRegistrar.sendJson(ctx, deleted ? 200 : 404, new JsonObject()
                .put("ok", deleted)
                .put("roleId", roleId));
    }

    public void resetRoles(RoutingContext ctx, GatewayPrincipal principal) {
        requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen rol-sjablonen resetten.");
        AppStateStore state = stateRegistry.active();
        state.resetDefaultRoles();
        JsonArray arr = new JsonArray();
        for (RoleDefinition role : state.listRoles()) {
            arr.add(role.toJson());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("roles", arr));
    }

    public void getNodeAcl(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, "/");
        AppStateStore state = stateRegistry.active();
        AdminContext adminCtx = resolveAdminContext(principal);
        Optional<DepartmentScope> matchingScope = adminCtx.findScopeForPath(path);
        boolean callerCanEdit = adminCtx.isCentralAdmin() || matchingScope.isPresent();

        NodeAcl local = state.findNodeAcl(path).orElseGet(() -> NodeAcl.inheritDefault(path));
        List<AclAssignment> effective = evaluator.resolveEffectiveAssignments(state, path);

        JsonArray effectiveArr = new JsonArray();
        for (AclAssignment a : effective) {
            effectiveArr.add(a.toJson());
        }

        JsonObject resp = new JsonObject()
                .put("path", path.value())
                .put("stateBackend", state.backendName())
                .put("inheritFromParent", local.inheritFromParent())
                .put("localAssignments", local.toJson().getJsonArray("localAssignments"))
                .put("effectiveAssignments", effectiveArr)
                .put("updatedAt", local.updatedAt().toString())
                .put("updatedBy", local.updatedBy())
                .put("isCentralAdmin", adminCtx.isCentralAdmin())
                .put("callerCanEdit", callerCanEdit)
                .put("callerScopeId", matchingScope.map(DepartmentScope::scopeId).orElse(""))
                .put("callerScopeGroupsOnly", matchingScope.map(DepartmentScope::groupsOnly).orElse(false))
                .put("callerScopePrefixes", new JsonArray(matchingScope.map(DepartmentScope::groupPrefixes).orElse(List.of())));

        Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
        resp.put("nativeSyncSupported", nativePort.isPresent());
        resp.put("nativeSourceOfTruth", nativePort.isPresent());
        boolean wantNative = nativePort.isPresent()
                && !"false".equalsIgnoreCase(ctx.request().getParam("includeNative"));
        if (wantNative) {
            try {
                JsonObject nativeAcl = nativePort.get().inspectNativeAcl(principal, path);
                enrichNativePermissions(nativeAcl, state.listRoles(), adminCtx, matchingScope.orElse(null));
                resp.put("nativeAcl", nativeAcl);
                resp.put("drift", computeNativeDrift(local, nativeAcl));
            } catch (Exception e) {
                resp.put("nativeAclError", e.getMessage());
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, resp);
    }

    /**
     * Direct FileNet CPE Source-of-Truth ACL editor ({@code PUT /api/v1/acl/native}).
     * Writes direct permissions and {@code InheritParentPermissions} directly to FileNet CPE
     * without duplicating base rights into {@code ecm_acls}, enforcing delegated department-admin
     * guardrails, dual-path OIDC {@code WRITE_ACL} verification, and Before/After audit logging.
     */
    public void saveDirectNativeAcl(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        NativeAclSyncPort nativePort = findActiveNativeAclPort()
                .orElseThrow(() -> DavException.badRequest("Directe FileNet CPE ACL-bewerking vereist de FileNet-backend."));
        DavPath path = RestContentApiHandler.parsePathParam(ctx, body.getString("path", "/"));
        String reason = Optional.ofNullable(body.getString("reason")).orElse("").trim();
        AdminContext adminCtx = resolveAdminContext(principal);
        DepartmentScope matchingScope = enforceScopeAccess(adminCtx, path);

        JsonObject beforeNative = nativePort.inspectNativeAcl(principal, path);
        enforceDualPathWriteAcl(principal, adminCtx, beforeNative, path);

        boolean beforeInherit = !Boolean.FALSE.equals(beforeNative.getBoolean("inheritParentPermissions", Boolean.TRUE));
        boolean nextInherit = path.isRoot()
                ? false
                : !Boolean.FALSE.equals(body.getBoolean("inheritParentPermissions", beforeInherit));

        JsonArray rawEntries = body.getJsonArray("directPermissions", new JsonArray());
        List<NativeAclSyncPort.NativePermissionEntry> finalEntries = buildGuardedDirectEntries(
                adminCtx, matchingScope, beforeNative, rawEntries
        );

        JsonObject afterNative = nativePort.saveDirectNativeAcl(principal, path, nextInherit, finalEntries);
        AppStateStore state = stateRegistry.active();
        enrichNativePermissions(afterNative, state.listRoles(), adminCtx, matchingScope);

        String action = (beforeInherit && !nextInherit)
                ? "BREAK_INHERITANCE"
                : ((!beforeInherit && nextInherit) ? "RESTORE_INHERITANCE" : "SAVE_NATIVE_ACL");
        String summary = "FileNet CPE ACL opgeslagen (overerving=" + (nextInherit ? "AAN" : "UIT")
                + ", directe regels=" + finalEntries.size() + ")";
        recordAclAudit(
                principal,
                action,
                path.value(),
                matchingScope != null ? matchingScope.scopeId() : "",
                reason,
                summary,
                compactAuditSnapshot(beforeNative),
                compactAuditSnapshot(afterNative)
        );
        openSearchIndexer.indexNodeAsync(principal, path);

        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("path", path.value())
                .put("action", action)
                .put("nativeAcl", afterNative));
    }

    /**
     * Links existing documents in a folder (or subtree) to their parent folder's FileNet
     * {@code SecurityFolder} so they inherit folder ACLs dynamically ({@code POST /api/v1/acl/link-documents}).
     */
    public void linkDocumentsToSecurityFolder(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        NativeAclSyncPort nativePort = findActiveNativeAclPort()
                .orElseThrow(() -> DavException.badRequest("SecurityFolder koppelen vereist de FileNet-backend."));
        DavPath path = RestContentApiHandler.parsePathParam(ctx, body.getString("path", "/"));
        boolean recursive = Boolean.TRUE.equals(body.getBoolean("recursive", false));
        boolean dryRun = !Boolean.FALSE.equals(body.getBoolean("dryRun", true));
        String reason = Optional.ofNullable(body.getString("reason")).orElse("").trim();

        AdminContext adminCtx = resolveAdminContext(principal);
        DepartmentScope matchingScope = enforceScopeAccess(adminCtx, path);
        if (!dryRun) {
            JsonObject currentNative = nativePort.inspectNativeAcl(principal, path);
            enforceDualPathWriteAcl(principal, adminCtx, currentNative, path);
        }

        JsonObject result = nativePort.linkDocumentsToSecurityFolder(principal, path, recursive, dryRun);
        if (!dryRun) {
            recordAclAudit(
                    principal,
                    "LINK_SECURITY_FOLDER",
                    path.value(),
                    matchingScope != null ? matchingScope.scopeId() : "",
                    reason,
                    "SecurityFolder gekoppeld op " + result.getInteger("linkedNow", 0)
                            + " document(en) (recursive=" + recursive + ")",
                    new JsonObject().put("needsLinking", result.getInteger("needsLinking", 0)),
                    new JsonObject()
                            .put("linkedNow", result.getInteger("linkedNow", 0))
                            .put("alreadyLinked", result.getInteger("alreadyLinked", 0))
                            .put("errorCount", result.getInteger("errorCount", 0))
            );
            openSearchIndexer.indexNodeAsync(principal, path);
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, result);
    }

    /**
     * Explicit on-demand FileNet CPE subtree scan ({@code POST /api/v1/acl/scan-subtree}).
     * Powered by a single paged {@code INSUBFOLDER} CPE query with zero background crawling.
     */
    public void scanSubtreeNativeAcls(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        NativeAclSyncPort nativePort = findActiveNativeAclPort()
                .orElseThrow(() -> DavException.badRequest("Subtree-scan vereist de FileNet-backend."));
        DavPath rootPath = DavPath.of(body.getString("rootPath", "/"));
        int maxFolders = Math.max(1, Math.min(body.getInteger("maxFolders", 500), 2000));
        AdminContext adminCtx = resolveAdminContext(principal);
        if (!adminCtx.isCentralAdmin()) {
            enforceScopeAccess(adminCtx, rootPath);
        }
        JsonObject scan = nativePort.scanSubtreeNativeAcls(principal, rootPath, maxFolders);
        List<RoleDefinition> allRoles = stateRegistry.active().listRoles();
        JsonArray folders = scan.getJsonArray("folders", new JsonArray());
        for (int i = 0; i < folders.size(); i++) {
            JsonObject folderObj = folders.getJsonObject(i);
            if (folderObj != null) {
                enrichNativePermissions(folderObj, allRoles, adminCtx, adminCtx.findScopeForPath(DavPath.of(folderObj.getString("path", "/"))).orElse(null));
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, scan);
    }

    /**
     * Compliance Before/After Audit Log viewer ({@code GET /api/v1/acl/audit-log}).
     */
    public void listAclAuditLog(RoutingContext ctx, GatewayPrincipal principal) {
        String pathPrefix = Optional.ofNullable(ctx.request().getParam("pathPrefix")).orElse("").trim();
        String actor = Optional.ofNullable(ctx.request().getParam("actor")).orElse("").trim();
        int limit = RestContentApiHandler.parseIntParam(ctx, "limit", 100, 1, 500);
        AdminContext adminCtx = resolveAdminContext(principal);
        requireAnyAdmin(adminCtx, "Alleen ECM- of afdelingsbeheerders mogen de ACL audit-log inzien.");

        List<AclAuditEntry> rawEntries = stateRegistry.active().listAclAudit(pathPrefix, actor, limit);
        JsonArray out = new JsonArray();
        for (AclAuditEntry entry : rawEntries) {
            if (!adminCtx.isCentralAdmin()) {
                boolean allowed = adminCtx.allowedScopes().stream()
                        .anyMatch(s -> s.containsPath(DavPath.of(entry.path())));
                if (!allowed) {
                    continue;
                }
            }
            out.add(entry.toJson());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("total", out.size())
                .put("entries", out));
    }

    private static JsonObject computeNativeDrift(NodeAcl local, JsonObject nativeAcl) {
        JsonArray perms = nativeAcl.getJsonArray("permissions", new JsonArray());
        Set<String> directNativeGrantees = new LinkedHashSet<>();
        int directCount = 0;
        int inheritedCount = 0;
        int defaultCount = 0;
        for (int i = 0; i < perms.size(); i++) {
            JsonObject p = perms.getJsonObject(i);
            if (p == null) {
                continue;
            }
            String cat = p.getString("sourceCategory", "DIRECT");
            if ("DIRECT".equals(cat)) {
                directCount++;
                String g = p.getString("granteeName", "");
                if (!g.isBlank() && !g.startsWith("#")) {
                    directNativeGrantees.add(extractShortGroupName(g).toLowerCase(Locale.ROOT));
                }
            } else if ("INHERITED".equals(cat)) {
                inheritedCount++;
            } else {
                defaultCount++;
            }
        }

        Set<String> gatewayGrantees = new LinkedHashSet<>();
        Map<String, String> gatewayDisplay = new LinkedHashMap<>();
        for (AclAssignment a : local.localAssignments()) {
            String key = extractShortGroupName(a.grantee()).toLowerCase(Locale.ROOT);
            gatewayGrantees.add(key);
            gatewayDisplay.put(key, a.grantee());
        }

        JsonArray missingInNative = new JsonArray();
        for (String key : gatewayGrantees) {
            if (!directNativeGrantees.contains(key)) {
                missingInNative.add(gatewayDisplay.getOrDefault(key, key));
            }
        }
        JsonArray extraInNative = new JsonArray();
        for (String key : directNativeGrantees) {
            if (!gatewayGrantees.contains(key)) {
                extraInNative.add(key);
            }
        }

        String status;
        if (gatewayGrantees.isEmpty() && directNativeGrantees.isEmpty()) {
            status = "IN_SYNC";
        } else if (missingInNative.isEmpty() && extraInNative.isEmpty()) {
            status = "IN_SYNC";
        } else if (gatewayGrantees.isEmpty() && !extraInNative.isEmpty()) {
            status = "NATIVE_ONLY";
        } else if (!missingInNative.isEmpty() && directNativeGrantees.isEmpty()) {
            status = "GATEWAY_ONLY";
        } else {
            status = "DRIFT_DETECTED";
        }

        return new JsonObject()
                .put("status", status)
                .put("directNativeCount", directCount)
                .put("inheritedNativeCount", inheritedCount)
                .put("defaultNativeCount", defaultCount)
                .put("missingInNative", missingInNative)
                .put("extraInNative", extraInNative);
    }

    public void saveNodeAcl(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, body.getString("path", "/"));
        enforceScopeAccess(resolveAdminContext(principal), path);
        boolean inherit = body.getBoolean("inheritFromParent", !path.isRoot());
        List<AclAssignment> localAssignments = new ArrayList<>();
        JsonArray arr = body.getJsonArray("localAssignments");
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                JsonObject item = arr.getJsonObject(i);
                if (item != null) {
                    JsonObject cleaned = item.copy();
                    cleaned.remove("inheritedFrom");
                    localAssignments.add(AclAssignment.fromJson(cleaned));
                }
            }
        }
        AppStateStore state = stateRegistry.active();
        NodeAcl saved = state.saveNodeAcl(new NodeAcl(
                path, inherit, localAssignments, Instant.now(), principal.userId()
        ));

        JsonObject resp = new JsonObject()
                .put("ok", true)
                .put("acl", saved.toJson());

        if (Boolean.TRUE.equals(body.getBoolean("syncNative", false))) {
            Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
            if (nativePort.isPresent()) {
                resp.put("nativeSync", nativePort.get().syncToNativeAcl(principal, path, saved, state.listRoles()));
            } else {
                resp.put("nativeSync", new JsonObject()
                        .put("ok", false)
                        .put("reason", "Active backend does not expose native ACL sync"));
            }
        }
        openSearchIndexer.indexNodeAsync(principal, path);
        RestApiRouterRegistrar.sendJson(ctx, 200, resp);
    }

    public void deleteNodeAcl(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, "/");
        enforceScopeAccess(resolveAdminContext(principal), path);
        stateRegistry.active().deleteNodeAcl(path);
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("path", path.value()));
    }

    public void resolveDirectoryUserGroups(RoutingContext ctx, GatewayPrincipal principal) {
        requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen groepslidmaatschappen opvragen.");
        String user = Optional.ofNullable(ctx.request().getParam("user")).orElse("").trim();
        if (user.isEmpty()) {
            throw DavException.badRequest("Query parameter 'user' is required");
        }
        Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
        List<String> groups = nativePort
                .map(p -> p.resolveUserGroups(principal, user))
                .orElse(List.of());
        JsonArray arr = new JsonArray();
        groups.forEach(arr::add);
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("user", user)
                .put("directoryConnected", nativePort.isPresent())
                .put("totalGroups", groups.size())
                .put("groups", arr));
    }

    public void simulate(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen de rechtensimulator gebruiken.");
        DavPath path = DavPath.of(body.getString("path", "/"));
        String testUserId = body.getString("userId", principal.userId());
        Set<String> testRoles = parseStringSet(body.getJsonArray("roles"));
        Set<String> testGroups = new LinkedHashSet<>(parseStringSet(body.getJsonArray("groups")));

        List<String> resolvedDirectoryGroups = List.of();
        if (Boolean.TRUE.equals(body.getBoolean("resolveDirectoryGroups", false))
                && testUserId != null && !testUserId.isBlank()) {
            Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
            if (nativePort.isPresent()) {
                resolvedDirectoryGroups = nativePort.get().resolveUserGroups(principal, testUserId.trim());
                testGroups.addAll(resolvedDirectoryGroups);
            }
        }

        GatewayPrincipal simulatedPrincipal = GatewayPrincipal.devPersona(
                testUserId, testUserId, testRoles, testGroups
        );
        EffectivePermissions result = evaluator.evaluate(simulatedPrincipal, path);
        ContentDownloadRateLimiter.QuotaResolution dlQuota = contentDownloadRateLimiter.resolveQuota(simulatedPrincipal);
        JsonArray resolvedArr = new JsonArray();
        resolvedDirectoryGroups.forEach(resolvedArr::add);
        JsonArray effectiveGroupsArr = new JsonArray();
        testGroups.forEach(effectiveGroupsArr::add);
        JsonObject out = result.toJson()
                .put("resolvedDirectoryGroups", resolvedArr)
                .put("effectiveGroups", effectiveGroupsArr)
                .put("contentDownloadLimitPerMin", dlQuota.limitPerMinute())
                .put("contentDownloadProfile", dlQuota.profileLabel());

        // Attach active Gateway folder policy (Layer 2)
        FolderWritePolicy folderPolicy = repositoryRegistry.active().find(principal, path)
                .map(FolderWritePolicy::fromNode)
                .orElse(FolderWritePolicy.UNRESTRICTED);
        out.put("folderPolicy", new JsonObject()
                .put("allowFiles", folderPolicy.allowFiles())
                .put("allowSubfolders", folderPolicy.allowSubfolders())
                .put("blockDownload", folderPolicy.blockDownload())
                .put("maxFileSizeMb", folderPolicy.maxFileSizeMb())
                .put("allowedExtensions", new JsonArray(folderPolicy.allowedExtensions()))
                .put("reason", folderPolicy.reason())
                .put("restricted", folderPolicy.isRestricted()));

        // When FileNet CPE is active, evaluate real effective FileNet bitmask (Source of Truth)
        Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
        out.put("nativeSourceOfTruth", nativePort.isPresent());
        if (nativePort.isPresent()) {
            try {
                JsonObject nativeAcl = nativePort.get().inspectNativeAcl(principal, path);
                boolean isFolder = !"Document".equalsIgnoreCase(nativeAcl.getString("objectType", "Folder"));
                JsonObject nativeEval = FileNetAccessMaskDecoder.evaluateEffectiveMask(
                        nativeAcl.getJsonArray("permissions", new JsonArray()),
                        isFolder,
                        testUserId,
                        testGroups,
                        nativeAcl.getString("owner", ""),
                        nativeAcl.getString("creator", "")
                );
                out.put("nativeEvaluation", nativeEval);
            } catch (Exception e) {
                out.put("nativeEvaluationError", e.getMessage());
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, out);
    }

    // --- Phase 2: Delegated Department / Subtree Administration Scopes ---

    public void listScopes(RoutingContext ctx, GatewayPrincipal principal) {
        AdminContext adminCtx = resolveAdminContext(principal);
        requireAnyAdmin(adminCtx, "Alleen ECM- of afdelingsbeheerders mogen afdelings-scopes inzien.");
        AppStateStore state = stateRegistry.active();
        List<DepartmentScope> scopes = adminCtx.isCentralAdmin()
                ? state.listDepartmentScopes()
                : adminCtx.allowedScopes();
        JsonArray arr = new JsonArray();
        for (DepartmentScope s : scopes) {
            arr.add(s.toJson());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("stateBackend", state.backendName())
                .put("totalScopes", scopes.size())
                .put("scopes", arr));
    }

    public void saveScope(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen afdelings-scopes beheren.");
        String pathScopeId = ctx.pathParam("scopeId");
        JsonObject merged = body.copy();
        if (pathScopeId != null && !pathScopeId.isBlank()) {
            merged.put("scopeId", pathScopeId.trim());
        }
        merged.put("updatedAt", Instant.now().toString());
        DepartmentScope saved = stateRegistry.active().saveDepartmentScope(DepartmentScope.fromJson(merged));
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("scope", saved.toJson()));
    }

    public void deleteScope(RoutingContext ctx, GatewayPrincipal principal) {
        requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen afdelings-scopes verwijderen.");
        String scopeId = ctx.pathParam("scopeId");
        if (scopeId == null || scopeId.isBlank()) {
            throw DavException.badRequest("Path parameter 'scopeId' is required");
        }
        boolean deleted = stateRegistry.active().deleteDepartmentScope(scopeId);
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", deleted)
                .put("scopeId", scopeId));
    }

    // --- Phase 3: Power-User Governance (Copy ACL, Replace Group in Subtree, Audit Export) ---

    public void copyNodeAcl(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        String rawSrc = body.getString("sourcePath");
        String rawDst = body.getString("targetPath");
        if (rawSrc == null || rawSrc.isBlank() || rawDst == null || rawDst.isBlank()) {
            throw DavException.badRequest("Both 'sourcePath' and 'targetPath' are required");
        }
        DavPath srcPath = DavPath.of(rawSrc);
        DavPath dstPath = DavPath.of(rawDst);
        if (srcPath.equals(dstPath)) {
            throw DavException.badRequest("sourcePath and targetPath must be different");
        }
        boolean copyInheritance = !Boolean.FALSE.equals(body.getBoolean("copyInheritance", true));
        boolean merge = Boolean.TRUE.equals(body.getBoolean("merge", false));
        boolean dryRun = Boolean.TRUE.equals(body.getBoolean("dryRun", true));
        boolean syncNative = Boolean.TRUE.equals(body.getBoolean("syncNative", false));
        String reason = Optional.ofNullable(body.getString("reason")).orElse("").trim();

        AdminContext adminCtx = resolveAdminContext(principal);
        DepartmentScope targetScope = enforceScopeAccess(adminCtx, dstPath);
        enforceScopeAccess(adminCtx, srcPath);

        Optional<NativeAclSyncPort> nativePortOpt = findActiveNativeAclPort();
        if (nativePortOpt.isPresent()) {
            NativeAclSyncPort nativePort = nativePortOpt.get();
            JsonObject srcNative = nativePort.inspectNativeAcl(principal, srcPath);
            JsonObject dstNative = nativePort.inspectNativeAcl(principal, dstPath);
            if (!dryRun) {
                enforceDualPathWriteAcl(principal, adminCtx, dstNative, dstPath);
            }

            List<NativeAclSyncPort.NativePermissionEntry> srcDirect = extractDirectEntries(srcNative);
            List<NativeAclSyncPort.NativePermissionEntry> dstDirect = extractDirectEntries(dstNative);
            List<NativeAclSyncPort.NativePermissionEntry> mergedEntries = new ArrayList<>();
            if (merge) {
                mergedEntries.addAll(dstDirect);
            }
            for (NativeAclSyncPort.NativePermissionEntry e : srcDirect) {
                if (!adminCtx.isCentralAdmin() && targetScope != null
                        && (FileNetAccessMaskDecoder.isSystemPrincipal(e.granteeName())
                        || !targetScope.matchesGroupPrefix(e.granteeName()))) {
                    continue;
                }
                boolean duplicate = mergedEntries.stream().anyMatch(x ->
                        x.granteeName().equalsIgnoreCase(e.granteeName())
                                && x.accessType().equalsIgnoreCase(e.accessType())
                                && x.accessMask() == e.accessMask()
                                && x.inheritableDepth() == e.inheritableDepth());
                if (!duplicate) {
                    mergedEntries.add(e);
                }
            }
            // Preserve read-only entries on target for delegated admins
            if (!adminCtx.isCentralAdmin() && targetScope != null) {
                for (NativeAclSyncPort.NativePermissionEntry existing : dstDirect) {
                    if (FileNetAccessMaskDecoder.isSystemPrincipal(existing.granteeName())
                            || !targetScope.matchesGroupPrefix(existing.granteeName())) {
                        boolean present = mergedEntries.stream().anyMatch(x ->
                                x.granteeName().equalsIgnoreCase(existing.granteeName())
                                        && x.accessType().equalsIgnoreCase(existing.accessType())
                                        && x.accessMask() == existing.accessMask());
                        if (!present) {
                            mergedEntries.add(existing);
                        }
                    }
                }
            }
            boolean srcInherit = !Boolean.FALSE.equals(srcNative.getBoolean("inheritParentPermissions", Boolean.TRUE));
            boolean dstInherit = !Boolean.FALSE.equals(dstNative.getBoolean("inheritParentPermissions", Boolean.TRUE));
            boolean nextInherit = dstPath.isRoot() ? false : (copyInheritance ? srcInherit : dstInherit);

            JsonObject resp = new JsonObject()
                    .put("ok", true)
                    .put("dryRun", dryRun)
                    .put("nativeSourceOfTruth", true)
                    .put("sourcePath", srcPath.value())
                    .put("targetPath", dstPath.value())
                    .put("previousAssignmentCount", dstDirect.size())
                    .put("newAssignmentCount", mergedEntries.size());
            if (!dryRun) {
                JsonObject afterNative = nativePort.saveDirectNativeAcl(principal, dstPath, nextInherit, mergedEntries);
                recordAclAudit(
                        principal,
                        "COPY_ACL",
                        dstPath.value(),
                        targetScope != null ? targetScope.scopeId() : "",
                        reason,
                        "FileNet ACL gekopieerd van " + srcPath.value() + " naar " + dstPath.value()
                                + " (merge=" + merge + ", regels=" + mergedEntries.size() + ")",
                        compactAuditSnapshot(dstNative),
                        compactAuditSnapshot(afterNative)
                );
                resp.put("nativeAcl", afterNative);
                openSearchIndexer.indexNodeAsync(principal, dstPath);
            }
            RestApiRouterRegistrar.sendJson(ctx, 200, resp);
            return;
        }

        AppStateStore state = stateRegistry.active();
        NodeAcl srcAcl = state.findNodeAcl(srcPath)
                .orElse(new NodeAcl(srcPath, !srcPath.isRoot(), List.of(), Instant.now(), principal.userId()));
        NodeAcl dstExisting = state.findNodeAcl(dstPath)
                .orElse(new NodeAcl(dstPath, !dstPath.isRoot(), List.of(), Instant.now(), principal.userId()));

        List<AclAssignment> nextAssignments = new ArrayList<>();
        if (merge) {
            nextAssignments.addAll(dstExisting.localAssignments());
        }
        for (AclAssignment a : srcAcl.localAssignments()) {
            boolean duplicate = nextAssignments.stream().anyMatch(e ->
                    e.granteeType() == a.granteeType()
                            && e.grantee().equalsIgnoreCase(a.grantee())
                            && e.roleId().equals(a.roleId()));
            if (!duplicate) {
                nextAssignments.add(a);
            }
        }
        boolean nextInherit = dstPath.isRoot()
                ? false
                : (copyInheritance ? srcAcl.inheritFromParent() : dstExisting.inheritFromParent());
        NodeAcl candidate = new NodeAcl(dstPath, nextInherit, nextAssignments, Instant.now(), principal.userId());

        JsonObject resp = new JsonObject()
                .put("ok", true)
                .put("dryRun", dryRun)
                .put("sourcePath", srcPath.value())
                .put("targetPath", dstPath.value())
                .put("previousAssignmentCount", dstExisting.localAssignments().size())
                .put("newAssignmentCount", candidate.localAssignments().size())
                .put("acl", candidate.toJson());

        if (!dryRun) {
            state.saveNodeAcl(candidate);
            if (syncNative) {
                findActiveNativeAclPort().ifPresent(port ->
                        resp.put("nativeSync", port.syncToNativeAcl(principal, dstPath, candidate, state.listRoles())));
            }
            openSearchIndexer.indexNodeAsync(principal, dstPath);
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, resp);
    }

    public void replaceGroupInSubtree(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        String rawRoot = body.getString("rootPath", "/");
        String fromGroup = Optional.ofNullable(body.getString("fromGroup")).orElse("").trim();
        String toGroup = Optional.ofNullable(body.getString("toGroup")).orElse("").trim();
        if (fromGroup.isEmpty() || toGroup.isEmpty()) {
            throw DavException.badRequest("Both 'fromGroup' and 'toGroup' are required");
        }
        String fromKey = normalizeGroupKey(fromGroup);
        String toKey = normalizeGroupKey(toGroup);
        if (fromKey.equals(toKey)) {
            throw DavException.badRequest("fromGroup and toGroup refer to the same group");
        }
        DavPath rootPath = DavPath.of(rawRoot);
        boolean dryRun = !Boolean.FALSE.equals(body.getBoolean("dryRun", true));
        boolean syncNative = Boolean.TRUE.equals(body.getBoolean("syncNative", false));
        String reason = Optional.ofNullable(body.getString("reason")).orElse("").trim();

        AdminContext adminCtx = resolveAdminContext(principal);
        DepartmentScope scope = enforceScopeAccess(adminCtx, rootPath);

        Optional<NativeAclSyncPort> nativePortOpt = findActiveNativeAclPort();
        if (nativePortOpt.isPresent()) {
            NativeAclSyncPort nativePort = nativePortOpt.get();
            if (!adminCtx.isCentralAdmin() && scope != null) {
                if (FileNetAccessMaskDecoder.isSystemPrincipal(fromGroup)
                        || FileNetAccessMaskDecoder.isSystemPrincipal(toGroup)
                        || !scope.matchesGroupPrefix(fromGroup)
                        || !scope.matchesGroupPrefix(toGroup)) {
                    throw DavException.forbidden("Afdelingsbeheerder mag alleen groepen binnen eigen prefix ("
                            + String.join(", ", scope.groupPrefixes()) + ") vervangen.");
                }
            }
            JsonObject scan = nativePort.scanSubtreeNativeAcls(principal, rootPath, 500);
            JsonArray scannedFolders = scan.getJsonArray("folders", new JsonArray());
            JsonArray affected = new JsonArray();
            int replacedEntries = 0;

            for (int i = 0; i < scannedFolders.size(); i++) {
                JsonObject folderObj = scannedFolders.getJsonObject(i);
                if (folderObj == null) {
                    continue;
                }
                DavPath folderPath = DavPath.of(folderObj.getString("path", "/"));
                List<NativeAclSyncPort.NativePermissionEntry> direct = extractDirectEntries(folderObj);
                List<NativeAclSyncPort.NativePermissionEntry> updated = new ArrayList<>();
                boolean changed = false;
                int countOnNode = 0;
                for (NativeAclSyncPort.NativePermissionEntry e : direct) {
                    if (normalizeGroupKey(e.granteeName()).equals(fromKey)) {
                        changed = true;
                        countOnNode++;
                        replacedEntries++;
                        NativeAclSyncPort.NativePermissionEntry candidate = new NativeAclSyncPort.NativePermissionEntry(
                                toGroup, e.accessType(), e.accessMask(), e.inheritableDepth()
                        );
                        boolean exists = updated.stream().anyMatch(x ->
                                normalizeGroupKey(x.granteeName()).equals(toKey)
                                        && x.accessType().equalsIgnoreCase(candidate.accessType())
                                        && x.accessMask() == candidate.accessMask()
                                        && x.inheritableDepth() == candidate.inheritableDepth());
                        if (!exists) {
                            updated.add(candidate);
                        }
                    } else {
                        updated.add(e);
                    }
                }
                if (changed) {
                    JsonObject item = new JsonObject()
                            .put("path", folderPath.value())
                            .put("replacedCount", countOnNode);
                    if (!dryRun) {
                        enforceDualPathWriteAcl(principal, adminCtx, folderObj, folderPath);
                        boolean inherit = !Boolean.FALSE.equals(folderObj.getBoolean("inheritParentPermissions", Boolean.TRUE));
                        JsonObject after = nativePort.saveDirectNativeAcl(principal, folderPath, inherit, updated);
                        recordAclAudit(
                                principal,
                                "REPLACE_GROUP",
                                folderPath.value(),
                                scope != null ? scope.scopeId() : "",
                                reason,
                                "Groep '" + fromGroup + "' vervangen door '" + toGroup + "' (" + countOnNode + " regel(s))",
                                compactAuditSnapshot(folderObj),
                                compactAuditSnapshot(after)
                        );
                        openSearchIndexer.indexNodeAsync(principal, folderPath);
                    }
                    affected.add(item);
                }
            }

            RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                    .put("ok", true)
                    .put("dryRun", dryRun)
                    .put("nativeSourceOfTruth", true)
                    .put("rootPath", rootPath.value())
                    .put("fromGroup", fromGroup)
                    .put("toGroup", toGroup)
                    .put("scannedFolderCount", scannedFolders.size())
                    .put("affectedNodes", affected.size())
                    .put("replacedEntries", replacedEntries)
                    .put("nodes", affected));
            return;
        }

        AppStateStore state = stateRegistry.active();
        List<RoleDefinition> allRoles = state.listRoles();
        Optional<NativeAclSyncPort> nativePort = syncNative ? findActiveNativeAclPort() : Optional.empty();

        JsonArray affected = new JsonArray();
        int replacedEntries = 0;
        for (NodeAcl acl : state.listNodeAcls()) {
            if (!isPathWithinSubtree(acl.path().value(), rootPath.value())) {
                continue;
            }
            boolean changed = false;
            int countOnNode = 0;
            List<AclAssignment> updated = new ArrayList<>();
            for (AclAssignment a : acl.localAssignments()) {
                if (a.granteeType() == AclAssignment.GranteeType.GROUP
                        && normalizeGroupKey(a.grantee()).equals(fromKey)) {
                    changed = true;
                    countOnNode++;
                    replacedEntries++;
                    boolean alreadyExists = updated.stream().anyMatch(e ->
                            e.granteeType() == AclAssignment.GranteeType.GROUP
                                    && normalizeGroupKey(e.grantee()).equals(toKey)
                                    && e.roleId().equals(a.roleId()));
                    if (!alreadyExists) {
                        updated.add(new AclAssignment(
                                toGroup,
                                AclAssignment.GranteeType.GROUP,
                                a.roleId(),
                                a.extraAllow(),
                                a.explicitDeny(),
                                a.expiresAt(),
                                null
                        ));
                    }
                } else {
                    updated.add(a);
                }
            }
            if (changed) {
                JsonObject item = new JsonObject()
                        .put("path", acl.path().value())
                        .put("replacedCount", countOnNode);
                if (!dryRun) {
                    NodeAcl saved = state.saveNodeAcl(new NodeAcl(
                            acl.path(), acl.inheritFromParent(), updated, Instant.now(), principal.userId()
                    ));
                    nativePort.ifPresent(port ->
                            item.put("nativeSync", port.syncToNativeAcl(principal, acl.path(), saved, allRoles)));
                    openSearchIndexer.indexNodeAsync(principal, acl.path());
                }
                affected.add(item);
            }
        }

        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("dryRun", dryRun)
                .put("rootPath", rootPath.value())
                .put("fromGroup", fromGroup)
                .put("toGroup", toGroup)
                .put("affectedNodes", affected.size())
                .put("replacedEntries", replacedEntries)
                .put("nodes", affected));
    }

    public void auditSubtreeAcls(RoutingContext ctx, GatewayPrincipal principal) {
        String rawRoot = ctx.request().getParam("rootPath");
        DavPath rootPath = DavPath.of(rawRoot == null || rawRoot.isBlank() ? "/" : rawRoot);
        enforceScopeAccess(resolveAdminContext(principal), rootPath);
        String format = Optional.ofNullable(ctx.request().getParam("format")).orElse("json").trim().toLowerCase(Locale.ROOT);

        Optional<NativeAclSyncPort> nativePortOpt = findActiveNativeAclPort();
        if (nativePortOpt.isPresent()) {
            JsonObject scan = nativePortOpt.get().scanSubtreeNativeAcls(principal, rootPath, 500);
            JsonArray folders = scan.getJsonArray("folders", new JsonArray());
            List<RoleDefinition> roles = stateRegistry.active().listRoles();
            if ("csv".equals(format)) {
                StringBuilder sb = new StringBuilder();
                sb.append("path,inheritParentPermissions,source,grantee,accessType,accessMaskHex,matchedLevel,matchedRole,inheritableDepth\n");
                for (int i = 0; i < folders.size(); i++) {
                    JsonObject f = folders.getJsonObject(i);
                    if (f == null || !Boolean.TRUE.equals(f.getBoolean("hasCustomAcl", false))) {
                        continue;
                    }
                    String fPath = f.getString("path", "/");
                    boolean inherit = !Boolean.FALSE.equals(f.getBoolean("inheritParentPermissions", Boolean.TRUE));
                    JsonArray perms = f.getJsonArray("permissions", new JsonArray());
                    boolean wroteRow = false;
                    for (int j = 0; j < perms.size(); j++) {
                        JsonObject p = perms.getJsonObject(j);
                        if (p == null || !"DIRECT".equals(p.getString("sourceCategory", ""))) {
                            continue;
                        }
                        int mask = p.getInteger("accessMask", 0);
                        int depth = p.getInteger("inheritableDepth", 0);
                        JsonObject decoded = p.getJsonObject("decodedMask", FileNetAccessMaskDecoder.decode(mask, true));
                        JsonObject roleMatch = FileNetAccessMaskDecoder.matchRolePreset(mask, true, depth, roles);
                        sb.append(csvCell(fPath)).append(',')
                                .append(inherit).append(',')
                                .append("DIRECT,")
                                .append(csvCell(p.getString("granteeName", ""))).append(',')
                                .append(csvCell(p.getString("accessType", "ALLOW"))).append(',')
                                .append(csvCell(decoded.getString("hexFull", ""))).append(',')
                                .append(csvCell(decoded.getString("matchedLevelLabel", ""))).append(',')
                                .append(csvCell(roleMatch != null ? roleMatch.getString("label", "") : "Aangepast")).append(',')
                                .append(depth).append('\n');
                        wroteRow = true;
                    }
                    if (!wroteRow) {
                        sb.append(csvCell(fPath)).append(',').append(inherit).append(",,,,,,,\n");
                    }
                }
                byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
                ctx.response()
                        .setStatusCode(200)
                        .putHeader("Content-Type", "text/csv; charset=utf-8")
                        .putHeader("Content-Disposition", "attachment; filename=\"ecm-filenet-acl-audit.csv\"")
                        .putHeader("Cache-Control", "no-store")
                        .end(Buffer.buffer(bytes));
                return;
            }
            RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                    .put("rootPath", rootPath.value())
                    .put("nativeSourceOfTruth", true)
                    .put("generatedAt", Instant.now().toString())
                    .put("scannedFolderCount", scan.getInteger("scannedFolderCount", 0))
                    .put("totalNodesWithCustomAcl", scan.getInteger("customAclFolderCount", 0))
                    .put("brokenInheritanceCount", scan.getInteger("brokenInheritanceCount", 0))
                    .put("nodes", folders));
            return;
        }

        AppStateStore state = stateRegistry.active();
        Map<String, RoleDefinition> rolesById = new LinkedHashMap<>();
        for (RoleDefinition r : state.listRoles()) {
            rolesById.put(r.roleId(), r);
        }

        List<NodeAcl> matching = state.listNodeAcls().stream()
                .filter(acl -> isPathWithinSubtree(acl.path().value(), rootPath.value()))
                .filter(acl -> !acl.inheritFromParent() || !acl.localAssignments().isEmpty())
                .sorted(Comparator.comparing(a -> a.path().value()))
                .toList();

        if ("csv".equals(format)) {
            StringBuilder sb = new StringBuilder();
            sb.append("path,inheritFromParent,granteeType,grantee,roleId,roleLabel,explicitDeny,updatedBy,updatedAt\n");
            for (NodeAcl acl : matching) {
                if (acl.localAssignments().isEmpty()) {
                    sb.append(csvCell(acl.path().value())).append(',')
                            .append(acl.inheritFromParent()).append(',')
                            .append(",,,,,")
                            .append(csvCell(acl.updatedBy())).append(',')
                            .append(csvCell(acl.updatedAt().toString())).append('\n');
                } else {
                    for (AclAssignment a : acl.localAssignments()) {
                        RoleDefinition r = rolesById.get(a.roleId());
                        String denies = a.explicitDeny().stream().map(Enum::name).reduce((x, y) -> x + ";" + y).orElse("");
                        sb.append(csvCell(acl.path().value())).append(',')
                                .append(acl.inheritFromParent()).append(',')
                                .append(csvCell(a.granteeType().name())).append(',')
                                .append(csvCell(a.grantee())).append(',')
                                .append(csvCell(a.roleId())).append(',')
                                .append(csvCell(r != null ? r.label() : a.roleId())).append(',')
                                .append(csvCell(denies)).append(',')
                                .append(csvCell(acl.updatedBy())).append(',')
                                .append(csvCell(acl.updatedAt().toString())).append('\n');
                    }
                }
            }
            byte[] bytes = sb.toString().getBytes(StandardCharsets.UTF_8);
            ctx.response()
                    .setStatusCode(200)
                    .putHeader("Content-Type", "text/csv; charset=utf-8")
                    .putHeader("Content-Disposition", "attachment; filename=\"ecm-acl-audit.csv\"")
                    .putHeader("Cache-Control", "no-store")
                    .end(Buffer.buffer(bytes));
            return;
        }

        JsonArray entries = new JsonArray();
        int brokenInheritanceCount = 0;
        int totalAssignments = 0;
        for (NodeAcl acl : matching) {
            if (!acl.inheritFromParent() && !acl.path().isRoot()) {
                brokenInheritanceCount++;
            }
            totalAssignments += acl.localAssignments().size();
            entries.add(acl.toJson());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("rootPath", rootPath.value())
                .put("generatedAt", Instant.now().toString())
                .put("totalNodesWithCustomAcl", matching.size())
                .put("brokenInheritanceCount", brokenInheritanceCount)
                .put("totalLocalAssignments", totalAssignments)
                .put("nodes", entries));
    }

    public void listFavorites(RoutingContext ctx, GatewayPrincipal principal) {
        AppStateStore state = stateRegistry.active();
        FilteringDavRepository repo = repositoryRegistry.active();
        List<UserFavorite> raw = state.listFavorites(principal.userId());

        JsonArray items = new JsonArray();
        for (UserFavorite fav : raw) {
            DavPath nodePath = DavPath.of(fav.nodePath());
            // Filter out nodes that no longer exist or are hidden from this user
            if (repo.find(principal, nodePath).isEmpty()) {
                continue;
            }
            items.add(fav.toJson());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("userId", principal.userId())
                .put("stateBackend", state.backendName())
                .put("favorites", items));
    }

    public void saveFavorite(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        String rawPath = body.getString("path");
        if (rawPath == null || rawPath.isBlank()) {
            throw DavException.badRequest("Missing 'path'");
        }
        DavPath path = DavPath.of(rawPath);
        DavNode node = repositoryRegistry.active().find(principal, path)
                .orElseThrow(() -> DavException.notFound("Node not found: " + path));

        UserFavorite fav = new UserFavorite(
                principal.userId(),
                node.id(),
                node.path().value(),
                body.getString("label", node.path().isRoot() ? "/" : node.displayName()),
                node.isCollection(),
                Instant.now()
        );
        UserFavorite saved = stateRegistry.active().saveFavorite(fav);
        RestApiRouterRegistrar.sendJson(ctx, 201, new JsonObject()
                .put("ok", true)
                .put("favorite", saved.toJson()));
    }

    public void removeFavorite(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, null);
        if (path == null) {
            throw DavException.badRequest("Query parameter 'path' is required");
        }
        boolean removed = stateRegistry.active().removeFavorite(principal.userId(), path.value());
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", removed)
                .put("path", path.value()));
    }

    public void listSubscriptions(RoutingContext ctx, GatewayPrincipal principal) {
        AppStateStore state = stateRegistry.active();
        JsonArray items = new JsonArray();
        for (UserSubscription sub : state.listSubscriptions(principal.userId())) {
            items.add(sub.toJson());
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("userId", principal.userId())
                .put("stateBackend", state.backendName())
                .put("subscriptions", items));
    }

    public void saveSubscription(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        String rawPath = body.getString("path");
        if (rawPath == null || rawPath.isBlank()) {
            throw DavException.badRequest("Missing 'path'");
        }
        DavPath path = DavPath.of(rawPath);
        DavNode node = repositoryRegistry.active().find(principal, path)
                .orElseThrow(() -> DavException.notFound("Node not found: " + path));

        List<String> events = new ArrayList<>(parseStringSet(body.getJsonArray("eventTypes")));
        UserSubscription sub = new UserSubscription(
                principal.userId(),
                node.id(),
                node.path().value(),
                events.isEmpty() ? UserSubscription.DEFAULT_EVENTS : events,
                Instant.now()
        );
        UserSubscription saved = stateRegistry.active().saveSubscription(sub);
        RestApiRouterRegistrar.sendJson(ctx, 201, new JsonObject()
                .put("ok", true)
                .put("subscription", saved.toJson()));
    }

    public void removeSubscription(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, null);
        if (path == null) {
            throw DavException.badRequest("Query parameter 'path' is required");
        }
        boolean removed = stateRegistry.active().removeSubscription(principal.userId(), path.value());
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", removed)
                .put("path", path.value()));
    }

    private AdminContext resolveAdminContext(GatewayPrincipal principal) {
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

        // Never grant central admin via DEV_PERSONA/SERVICE_ACCOUNT in PRODUCTION.
        // In local dev/test, only explicit dev-admin personas ("elwin", "admin") or SERVICE_ACCOUNT get central admin
        // so non-admin personas ("lezer", "zoeker", "collega") are strictly tested as unprivileged users.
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

    private void requireAnyAdmin(GatewayPrincipal principal, String message) {
        requireAnyAdmin(resolveAdminContext(principal), message);
    }

    private static void requireAnyAdmin(AdminContext adminCtx, String message) {
        if (!adminCtx.isCentralAdmin() && !adminCtx.isDelegatedAdmin()) {
            throw DavException.forbidden(message);
        }
    }

    private DepartmentScope enforceScopeAccess(AdminContext adminCtx, DavPath targetPath) {
        Optional<DepartmentScope> match = adminCtx.findScopeForPath(targetPath);
        if (adminCtx.isCentralAdmin()) {
            return match.orElse(null);
        }
        return match.orElseThrow(() -> DavException.forbidden(
                "Geen beheerrechten op map '" + targetPath.value()
                        + "'. Je bent geen centrale ECM-beheerder en deze map valt buiten je toegewezen afdelings-scope."));
    }

    private void enforceDualPathWriteAcl(
            GatewayPrincipal principal,
            AdminContext adminCtx,
            JsonObject nativeAcl,
            DavPath path
    ) {
        if (principal.isBasicPassthrough() || adminCtx.isCentralAdmin()) {
            return;
        }
        boolean isFolder = !"Document".equalsIgnoreCase(nativeAcl.getString("objectType", "Folder"));
        JsonObject eval = FileNetAccessMaskDecoder.evaluateEffectiveMask(
                nativeAcl.getJsonArray("permissions", new JsonArray()),
                isFolder,
                principal.userId(),
                adminCtx.effectiveGroups(),
                nativeAcl.getString("owner", ""),
                nativeAcl.getString("creator", "")
        );
        if (!Boolean.TRUE.equals(eval.getBoolean("hasWriteAcl", false))) {
            throw DavException.forbidden(
                    "Geen FileNet WRITE_ACL recht op '" + path.value()
                            + "' voor OIDC-gebruiker '" + principal.userId() + "'.");
        }
    }

    private List<NativeAclSyncPort.NativePermissionEntry> buildGuardedDirectEntries(
            AdminContext adminCtx,
            DepartmentScope scope,
            JsonObject beforeNative,
            JsonArray submitted
    ) {
        List<NativeAclSyncPort.NativePermissionEntry> out = new ArrayList<>();
        if (adminCtx.isCentralAdmin()) {
            for (int i = 0; i < submitted.size(); i++) {
                JsonObject item = submitted.getJsonObject(i);
                if (item == null) {
                    continue;
                }
                String grantee = Optional.ofNullable(item.getString("granteeName")).orElse("").trim();
                int mask = item.getInteger("accessMask", 0);
                if (grantee.isEmpty() || mask == 0) {
                    continue;
                }
                out.add(new NativeAclSyncPort.NativePermissionEntry(
                        grantee,
                        item.getString("accessType", "ALLOW"),
                        mask,
                        item.getInteger("inheritableDepth", -1)
                ));
            }
            return out;
        }

        // Delegated admin: preserve existing read-only (system or out-of-prefix) direct entries untouched
        for (NativeAclSyncPort.NativePermissionEntry existing : extractDirectEntries(beforeNative)) {
            if (!canEditGrantee(adminCtx, scope, existing.granteeName())) {
                out.add(existing);
            }
        }
        for (int i = 0; i < submitted.size(); i++) {
            JsonObject item = submitted.getJsonObject(i);
            if (item == null) {
                continue;
            }
            String grantee = Optional.ofNullable(item.getString("granteeName")).orElse("").trim();
            int mask = item.getInteger("accessMask", 0);
            if (grantee.isEmpty() || mask == 0) {
                continue;
            }
            if (!canEditGrantee(adminCtx, scope, grantee)) {
                // Skip silently if it was echoed back from existing read-only list; reject if newly altered
                boolean unchanged = out.stream().anyMatch(e ->
                        e.granteeName().equalsIgnoreCase(grantee)
                                && e.accessMask() == mask
                                && e.accessType().equalsIgnoreCase(item.getString("accessType", "ALLOW"))
                                && e.inheritableDepth() == item.getInteger("inheritableDepth", -1));
                if (unchanged) {
                    continue;
                }
                throw DavException.forbidden("Afdelingsbeheerder mag '" + grantee
                        + "' niet aanpassen (valt buiten scope-prefix "
                        + (scope != null ? String.join(", ", scope.groupPrefixes()) : "") + ").");
            }
            String granteeType = Optional.ofNullable(item.getString("granteeType")).orElse("GROUP");
            if (scope != null && scope.groupsOnly() && granteeType.toUpperCase(Locale.ROOT).contains("USER")) {
                throw DavException.badRequest("Deze afdelings-scope staat alleen AD/ISVD-groepen toe (geen losse gebruikers).");
            }
            out.add(new NativeAclSyncPort.NativePermissionEntry(
                    grantee,
                    item.getString("accessType", "ALLOW"),
                    mask,
                    item.getInteger("inheritableDepth", -1)
            ));
        }
        return out;
    }

    private static List<NativeAclSyncPort.NativePermissionEntry> extractDirectEntries(JsonObject nativeObj) {
        List<NativeAclSyncPort.NativePermissionEntry> list = new ArrayList<>();
        JsonArray perms = nativeObj.getJsonArray("permissions", new JsonArray());
        for (int i = 0; i < perms.size(); i++) {
            JsonObject p = perms.getJsonObject(i);
            if (p != null && "DIRECT".equals(p.getString("sourceCategory", ""))) {
                list.add(new NativeAclSyncPort.NativePermissionEntry(
                        p.getString("granteeName", ""),
                        p.getString("accessType", "ALLOW"),
                        p.getInteger("accessMask", 0),
                        p.getInteger("inheritableDepth", 0)
                ));
            }
        }
        return list;
    }

    private static boolean canEditGrantee(AdminContext adminCtx, DepartmentScope scope, String granteeName) {
        if (adminCtx.isCentralAdmin()) {
            return true;
        }
        if (scope == null || FileNetAccessMaskDecoder.isSystemPrincipal(granteeName)) {
            return false;
        }
        return scope.matchesGroupPrefix(granteeName);
    }

    private static void enrichNativePermissions(
            JsonObject nativeObj,
            List<RoleDefinition> roleCatalog,
            AdminContext adminCtx,
            DepartmentScope scope
    ) {
        if (nativeObj == null) {
            return;
        }
        boolean isFolder = !"Document".equalsIgnoreCase(nativeObj.getString("objectType", "Folder"));
        JsonArray perms = nativeObj.getJsonArray("permissions");
        if (perms == null) {
            return;
        }
        for (int i = 0; i < perms.size(); i++) {
            JsonObject p = perms.getJsonObject(i);
            if (p == null) {
                continue;
            }
            int mask = p.getInteger("accessMask", 0);
            int depth = p.getInteger("inheritableDepth", 0);
            String grantee = p.getString("granteeName", "");
            String cat = p.getString("sourceCategory", "DIRECT");
            JsonObject roleMatch = FileNetAccessMaskDecoder.matchRolePreset(mask, isFolder, depth, roleCatalog);
            if (roleMatch != null) {
                p.put("matchedRole", roleMatch);
            }
            p.put("isSystemPrincipal", FileNetAccessMaskDecoder.isSystemPrincipal(grantee));
            p.put("editableByCaller", "DIRECT".equals(cat) && canEditGrantee(adminCtx, scope, grantee));
        }
    }

    private static JsonObject compactAuditSnapshot(JsonObject nativeAcl) {
        if (nativeAcl == null) {
            return new JsonObject();
        }
        JsonArray directSummary = new JsonArray();
        JsonArray perms = nativeAcl.getJsonArray("permissions", new JsonArray());
        for (int i = 0; i < perms.size(); i++) {
            JsonObject p = perms.getJsonObject(i);
            if (p != null && "DIRECT".equals(p.getString("sourceCategory", ""))) {
                int mask = p.getInteger("accessMask", 0);
                JsonObject decoded = p.getJsonObject("decodedMask", FileNetAccessMaskDecoder.decode(mask, true));
                directSummary.add(new JsonObject()
                        .put("granteeName", p.getString("granteeName", ""))
                        .put("accessType", p.getString("accessType", "ALLOW"))
                        .put("accessMask", mask)
                        .put("hex", decoded.getString("hexFull", String.format("0x%08X", mask)))
                        .put("level", decoded.getString("matchedLevelLabel", ""))
                        .put("inheritableDepth", p.getInteger("inheritableDepth", 0)));
            }
        }
        return new JsonObject()
                .put("inheritParentPermissions", !Boolean.FALSE.equals(nativeAcl.getBoolean("inheritParentPermissions", Boolean.TRUE)))
                .put("directPermissions", directSummary);
    }

    private void recordAclAudit(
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
                beforeState,
                afterState
        );
        stateRegistry.active().appendAclAudit(entry);
        LOG.info("ACL_AUDIT action={} actor={} auth={} path={} scope={} reason={} summary={}",
                entry.action(), entry.actor(), entry.authMode(), entry.path(),
                entry.scopeId(), entry.reason(), entry.summary());
    }

    private Optional<NativeAclSyncPort> findActiveNativeAclPort() {
        String activeBackend = repositoryRegistry.active().backendName();
        for (NativeAclSyncPort port : nativeAclSyncPorts) {
            if (port.backendName().equalsIgnoreCase(activeBackend)) {
                return Optional.of(port);
            }
        }
        return Optional.empty();
    }

    private static Set<String> parseStringSet(JsonArray arr) {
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

    private static String extractShortGroupName(String raw) {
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

    private static String normalizeGroupKey(String shortName) {
        return extractShortGroupName(shortName).toLowerCase(Locale.ROOT);
    }

    private static boolean isPathWithinSubtree(String path, String rootPath) {
        if ("/".equals(rootPath)) {
            return true;
        }
        return path.equals(rootPath) || path.startsWith(rootPath + "/");
    }

    private static List<String> parseCommaListLower(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        List<String> list = new ArrayList<>();
        for (String part : raw.split(",")) {
            String trimmed = part.trim().toLowerCase(Locale.ROOT);
            if (!trimmed.isEmpty()) {
                list.add(trimmed);
            }
        }
        return list;
    }

    private static boolean matchesAnyPrefix(String shortName, List<String> prefixesLower) {
        String lower = shortName == null ? "" : shortName.toLowerCase(Locale.ROOT);
        for (String p : prefixesLower) {
            if (lower.startsWith(p)) {
                return true;
            }
        }
        return false;
    }

    private static String csvCell(String raw) {
        String s = raw == null ? "" : raw;
        if (!s.isEmpty()) {
            char first = s.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                s = "'" + s;
            }
        }
        if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }
}
