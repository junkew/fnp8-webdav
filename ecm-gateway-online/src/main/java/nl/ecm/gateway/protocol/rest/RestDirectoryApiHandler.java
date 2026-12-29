package nl.ecm.gateway.protocol.rest;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.protocol.http.VertxJsonBridge;

/**
 * Focused REST/JSON v1 handler for unified AD/ISVD Group &amp; User Directory lookups.
 */
@ApplicationScoped
public class RestDirectoryApiHandler {

    private final AppStateStoreRegistry stateRegistry;
    private final RepositoryRegistry repositoryRegistry;
    private final AdminAuthorizationService adminAuth;

    @Inject
    public RestDirectoryApiHandler(
            AppStateStoreRegistry stateRegistry,
            RepositoryRegistry repositoryRegistry,
            AdminAuthorizationService adminAuth
    ) {
        this.stateRegistry = stateRegistry;
        this.repositoryRegistry = repositoryRegistry;
        this.adminAuth = adminAuth;
    }

    public void listDirectoryGroups(RoutingContext ctx, GatewayPrincipal principal) {
        adminAuth.requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen de groepsdirectory raadplegen.");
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

        Optional<NativeAclSyncPort> nativePort = adminAuth.findActiveNativeAclPort();
        boolean directoryQueried = false;
        String directoryRealm = null;
        if (nativePort.isPresent()) {
            int fetchLimit = query.isEmpty() ? Math.min(Math.max(limit + offset, 200), 500) : Math.min(Math.max(limit, 50), 200);
            List<JsonObject> liveGroups = nativePort.get().searchDirectoryGroups(principal, query, fetchLimit)
                    .stream().map(VertxJsonBridge::toVertx).toList();
            if (!liveGroups.isEmpty()) {
                directoryQueried = true;
            }
            for (JsonObject g : liveGroups) {
                String sn = g.getString("shortName", "");
                if (sn.isBlank()) {
                    continue;
                }
                String key = AdminAuthorizationService.normalizeGroupKey(sn);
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

        for (RoleDefinition role : allRoles) {
            for (String raw : role.boundGroups()) {
                if (raw == null || raw.isBlank()) {
                    continue;
                }
                String sn = AdminAuthorizationService.extractShortGroupName(raw);
                String key = AdminAuthorizationService.normalizeGroupKey(sn);
                GroupBucket b = buckets.computeIfAbsent(key, k -> new GroupBucket(k, sn));
                b.rawNames.add(raw.trim());
                if (b.distinguishedName == null && raw.contains("=")) {
                    b.distinguishedName = raw.trim();
                }
                b.sources.add("ROLE_BINDING");
                b.boundRoles.put(role.roleId(), role);
            }
        }

        for (NodeAcl acl : state.listNodeAcls()) {
            boolean pathInSubtree = AdminAuthorizationService.isPathWithinSubtree(acl.path().value(), rootPath);
            for (AclAssignment a : acl.localAssignments()) {
                if (a.granteeType() != AclAssignment.GranteeType.GROUP || a.grantee() == null || a.grantee().isBlank()) {
                    continue;
                }
                String sn = AdminAuthorizationService.extractShortGroupName(a.grantee());
                String key = AdminAuthorizationService.normalizeGroupKey(sn);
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

        for (String raw : principal.groups()) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String sn = AdminAuthorizationService.extractShortGroupName(raw);
            String key = AdminAuthorizationService.normalizeGroupKey(sn);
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

    public void listDirectoryUsers(RoutingContext ctx, GatewayPrincipal principal) {
        adminAuth.requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen de gebruikersdirectory raadplegen.");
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
        Optional<NativeAclSyncPort> nativePort = adminAuth.findActiveNativeAclPort();
        boolean directoryQueried = false;
        String directoryRealm = null;

        if (nativePort.isPresent()) {
            int fetchLimit = query.isEmpty() ? Math.min(limit, 50) : Math.min(Math.max(limit, 25), 200);
            List<JsonObject> liveUsers = nativePort.get().searchDirectoryUsers(principal, query, fetchLimit)
                    .stream().map(VertxJsonBridge::toVertx).toList();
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

    public void resolveDirectoryUserGroups(RoutingContext ctx, GatewayPrincipal principal) {
        adminAuth.requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen groepslidmaatschappen opvragen.");
        String user = Optional.ofNullable(ctx.request().getParam("user")).orElse("").trim();
        if (user.isEmpty()) {
            throw DavException.badRequest("Query parameter 'user' is required");
        }
        Optional<NativeAclSyncPort> nativePort = adminAuth.findActiveNativeAclPort();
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
}
