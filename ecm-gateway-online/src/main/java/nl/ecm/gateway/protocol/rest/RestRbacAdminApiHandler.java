package nl.ecm.gateway.protocol.rest;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.search.EcmOpenSearchIndexer;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.UserFavorite;
import nl.ecm.gateway.core.state.UserSubscription;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;

/**
 * REST/JSON v1 handlers for configurable RBAC Roles, Capabilities, Node ACLs, Effective Permission
 * Simulation ("Test as user..."), and Per-User Favorites/Subscriptions (Filesystem or PostgreSQL).
 */
@ApplicationScoped
public class RestRbacAdminApiHandler {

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
        for (EcmCapability.CapabilityGroup group : EcmCapability.CapabilityGroup.values()) {
            JsonArray caps = new JsonArray();
            for (EcmCapability cap : EcmCapability.values()) {
                if (cap.group() == group) {
                    caps.add(new JsonObject()
                            .put("id", cap.name())
                            .put("label", cap.label())
                            .put("description", cap.description())
                            .put("appliesToFolder", cap.appliesToFolder())
                            .put("appliesToDocument", cap.appliesToDocument())
                            .put("fileNetAccessMask", cap.fileNetAccessMask()));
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
                .put("groups", groups));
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

    public void saveRole(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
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
        String roleId = ctx.pathParam("roleId");
        boolean deleted = stateRegistry.active().deleteRole(roleId);
        RestApiRouterRegistrar.sendJson(ctx, deleted ? 200 : 404, new JsonObject()
                .put("ok", deleted)
                .put("roleId", roleId));
    }

    public void resetRoles(RoutingContext ctx, GatewayPrincipal principal) {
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
                .put("updatedBy", local.updatedBy());

        Optional<NativeAclSyncPort> nativePort = findActiveNativeAclPort();
        resp.put("nativeSyncSupported", nativePort.isPresent());
        if (nativePort.isPresent() && "true".equalsIgnoreCase(ctx.request().getParam("includeNative"))) {
            try {
                resp.put("nativeAcl", nativePort.get().inspectNativeAcl(principal, path));
            } catch (Exception e) {
                resp.put("nativeAclError", e.getMessage());
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, resp);
    }

    public void saveNodeAcl(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, body.getString("path", "/"));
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
        stateRegistry.active().deleteNodeAcl(path);
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("path", path.value()));
    }

    public void simulate(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        DavPath path = DavPath.of(body.getString("path", "/"));
        String testUserId = body.getString("userId", principal.userId());
        Set<String> testRoles = parseStringSet(body.getJsonArray("roles"));
        Set<String> testGroups = parseStringSet(body.getJsonArray("groups"));

        GatewayPrincipal simulatedPrincipal = GatewayPrincipal.devPersona(
                testUserId, testUserId, testRoles, testGroups
        );
        EffectivePermissions result = evaluator.evaluate(simulatedPrincipal, path);
        ContentDownloadRateLimiter.QuotaResolution dlQuota = contentDownloadRateLimiter.resolveQuota(simulatedPrincipal);
        JsonObject out = result.toJson()
                .put("contentDownloadLimitPerMin", dlQuota.limitPerMinute())
                .put("contentDownloadProfile", dlQuota.profileLabel());
        RestApiRouterRegistrar.sendJson(ctx, 200, out);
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
}
