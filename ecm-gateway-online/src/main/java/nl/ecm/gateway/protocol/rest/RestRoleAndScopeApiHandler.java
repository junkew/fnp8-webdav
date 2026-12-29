package nl.ecm.gateway.protocol.rest;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.DepartmentScope;
import nl.ecm.gateway.protocol.http.VertxJsonBridge;

/**
 * Focused REST/JSON v1 handler for Admin Context, Capabilities, Configurable Roles, and
 * Delegated Department Scopes, recording compliance audit entries on every mutation and
 * invalidating the {@link EffectivePermissionEvaluator} role cache.
 */
@ApplicationScoped
public class RestRoleAndScopeApiHandler {

    private final AppStateStoreRegistry stateRegistry;
    private final RepositoryRegistry repositoryRegistry;
    private final AdminAuthorizationService adminAuth;
    private final EffectivePermissionEvaluator evaluator;

    @Inject
    public RestRoleAndScopeApiHandler(
            AppStateStoreRegistry stateRegistry,
            RepositoryRegistry repositoryRegistry,
            AdminAuthorizationService adminAuth,
            EffectivePermissionEvaluator evaluator
    ) {
        this.stateRegistry = stateRegistry;
        this.repositoryRegistry = repositoryRegistry;
        this.adminAuth = adminAuth;
        this.evaluator = evaluator;
    }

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
                            .put("decodedMask", VertxJsonBridge.toVertx(FileNetAccessMaskDecoder.decode(
                                    cap.fileNetAccessMask(), cap.appliesToFolder() && !cap.appliesToDocument()))));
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
                .put("fileNetBits", VertxJsonBridge.toVertx(FileNetAccessMaskDecoder.allBitsJson()))
                .put("groups", groups));
    }

    public void getAdminContext(RoutingContext ctx, GatewayPrincipal principal) {
        AdminAuthorizationService.AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        AppStateStore state = stateRegistry.active();
        JsonArray groupsArr = new JsonArray();
        adminCtx.effectiveGroups().forEach(groupsArr::add);
        JsonArray scopesArr = new JsonArray();
        adminCtx.allowedScopes().forEach(s -> scopesArr.add(VertxJsonBridge.toVertx(s.toJson())));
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
            arr.add(VertxJsonBridge.toVertx(role.toJson()));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("stateBackend", state.backendName())
                .put("roles", arr));
    }

    public void saveRole(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        adminAuth.requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen rol-sjablonen wijzigen.");
        String pathRoleId = ctx.pathParam("roleId");
        JsonObject merged = body.copy();
        if (pathRoleId != null && !pathRoleId.isBlank()) {
            merged.put("roleId", pathRoleId.trim());
        }
        AppStateStore state = stateRegistry.active();
        RoleDefinition candidate = RoleDefinition.fromJson(VertxJsonBridge.toJackson(merged));
        Optional<RoleDefinition> before = state.findRole(candidate.roleId());
        RoleDefinition saved = state.saveRole(candidate);
        evaluator.invalidateRoleCache();

        adminAuth.recordAudit(
                principal,
                "SAVE_ROLE",
                "/",
                "",
                Optional.ofNullable(body.getString("reason")).orElse(""),
                "Rol '" + saved.roleId() + "' opgeslagen (" + saved.label() + ")",
                before.map(r -> VertxJsonBridge.toVertx(r.toJson())).orElse(new JsonObject()),
                VertxJsonBridge.toVertx(saved.toJson())
        );
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("role", VertxJsonBridge.toVertx(saved.toJson())));
    }

    public void deleteRole(RoutingContext ctx, GatewayPrincipal principal) {
        adminAuth.requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen rol-sjablonen verwijderen.");
        String roleId = ctx.pathParam("roleId");
        AppStateStore state = stateRegistry.active();
        Optional<RoleDefinition> before = state.findRole(roleId);
        boolean deleted = state.deleteRole(roleId);
        if (deleted) {
            evaluator.invalidateRoleCache();
            adminAuth.recordAudit(
                    principal,
                    "DELETE_ROLE",
                    "/",
                    "",
                    "",
                    "Rol '" + roleId + "' verwijderd",
                    before.map(r -> VertxJsonBridge.toVertx(r.toJson())).orElse(new JsonObject()),
                    new JsonObject()
            );
        }
        RestApiRouterRegistrar.sendJson(ctx, deleted ? 200 : 404, new JsonObject()
                .put("ok", deleted)
                .put("roleId", roleId));
    }

    public void resetRoles(RoutingContext ctx, GatewayPrincipal principal) {
        adminAuth.requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen rol-sjablonen resetten.");
        AppStateStore state = stateRegistry.active();
        int beforeCount = state.listRoles().size();
        state.resetDefaultRoles();
        evaluator.invalidateRoleCache();
        List<RoleDefinition> after = state.listRoles();

        adminAuth.recordAudit(
                principal,
                "RESET_ROLES",
                "/",
                "",
                "",
                "Standaard rolcatalogus hersteld (" + after.size() + " rollen)",
                new JsonObject().put("roleCount", beforeCount),
                new JsonObject().put("roleCount", after.size())
        );

        JsonArray arr = new JsonArray();
        for (RoleDefinition role : after) {
            arr.add(VertxJsonBridge.toVertx(role.toJson()));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("roles", arr));
    }

    public void listScopes(RoutingContext ctx, GatewayPrincipal principal) {
        AdminAuthorizationService.AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        adminAuth.requireAnyAdmin(adminCtx, "Alleen ECM- of afdelingsbeheerders mogen afdelings-scopes inzien.");
        AppStateStore state = stateRegistry.active();
        List<DepartmentScope> scopes = adminCtx.isCentralAdmin()
                ? state.listDepartmentScopes()
                : adminCtx.allowedScopes();
        JsonArray arr = new JsonArray();
        for (DepartmentScope s : scopes) {
            arr.add(VertxJsonBridge.toVertx(s.toJson()));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("stateBackend", state.backendName())
                .put("totalScopes", scopes.size())
                .put("scopes", arr));
    }

    public void saveScope(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        adminAuth.requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen afdelings-scopes beheren.");
        String pathScopeId = ctx.pathParam("scopeId");
        JsonObject merged = body.copy();
        if (pathScopeId != null && !pathScopeId.isBlank()) {
            merged.put("scopeId", pathScopeId.trim());
        }
        merged.put("updatedAt", Instant.now().toString());
        AppStateStore state = stateRegistry.active();
        DepartmentScope candidate = DepartmentScope.fromJson(VertxJsonBridge.toJackson(merged));
        Optional<DepartmentScope> before = state.listDepartmentScopes().stream()
                .filter(s -> s.scopeId().equalsIgnoreCase(candidate.scopeId()))
                .findFirst();
        DepartmentScope saved = state.saveDepartmentScope(candidate);

        adminAuth.recordAudit(
                principal,
                "SAVE_SCOPE",
                saved.rootPath(),
                saved.scopeId(),
                Optional.ofNullable(body.getString("reason")).orElse(""),
                "Afdelings-scope '" + saved.scopeId() + "' opgeslagen voor " + saved.rootPath(),
                before.map(s -> VertxJsonBridge.toVertx(s.toJson())).orElse(new JsonObject()),
                VertxJsonBridge.toVertx(saved.toJson())
        );
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("scope", VertxJsonBridge.toVertx(saved.toJson())));
    }

    public void deleteScope(RoutingContext ctx, GatewayPrincipal principal) {
        adminAuth.requireCentralAdmin(principal, "Alleen centrale ECM-beheerders mogen afdelings-scopes verwijderen.");
        String scopeId = ctx.pathParam("scopeId");
        if (scopeId == null || scopeId.isBlank()) {
            throw DavException.badRequest("Path parameter 'scopeId' is required");
        }
        AppStateStore state = stateRegistry.active();
        Optional<DepartmentScope> before = state.listDepartmentScopes().stream()
                .filter(s -> s.scopeId().equalsIgnoreCase(scopeId.trim()))
                .findFirst();
        boolean deleted = state.deleteDepartmentScope(scopeId);
        if (deleted) {
            adminAuth.recordAudit(
                    principal,
                    "DELETE_SCOPE",
                    before.map(DepartmentScope::rootPath).orElse("/"),
                    scopeId,
                    "",
                    "Afdelings-scope '" + scopeId + "' verwijderd",
                    before.map(s -> VertxJsonBridge.toVertx(s.toJson())).orElse(new JsonObject()),
                    new JsonObject()
            );
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", deleted)
                .put("scopeId", scopeId));
    }
}
