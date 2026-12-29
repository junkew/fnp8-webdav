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
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.state.AclAuditEntry;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.DepartmentScope;
import nl.ecm.gateway.protocol.http.VertxJsonBridge;
import nl.ecm.gateway.protocol.rest.AdminAuthorizationService.AdminContext;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;

/**
 * Focused REST/JSON v1 handler for Node ACLs, Direct FileNet CPE Source-of-Truth ACL mutations,
 * Effective Permission Simulation, Subtree Governance (Copy/Replace/Scan/Link), and Audit Exports.
 *
 * <p>Roles/Capabilities/Scopes live in {@link RestRoleAndScopeApiHandler}, directory lookups in
 * {@link RestDirectoryApiHandler}, favorites/subscriptions in {@link RestUserStateApiHandler},
 * and shared authorization/auditing in {@link AdminAuthorizationService}.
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
    AdminAuthorizationService adminAuth;

    @Inject
    ContentDownloadRateLimiter contentDownloadRateLimiter;

    public void requireCentralAdmin(GatewayPrincipal principal, String message) {
        adminAuth.requireCentralAdmin(principal, message);
    }

    public void getNodeAcl(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, "/");
        AppStateStore state = stateRegistry.active();
        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        Optional<DepartmentScope> matchingScope = adminCtx.findScopeForPath(path);
        boolean callerCanEdit = adminCtx.isCentralAdmin() || matchingScope.isPresent();

        NodeAcl local = state.findNodeAcl(path).orElseGet(() -> NodeAcl.inheritDefault(path));
        List<AclAssignment> effective = evaluator.resolveEffectiveAssignments(state, path);

        JsonArray effectiveArr = new JsonArray();
        for (AclAssignment a : effective) {
            effectiveArr.add(VertxJsonBridge.toVertx(a.toJson()));
        }

        JsonObject resp = new JsonObject()
                .put("path", path.value())
                .put("stateBackend", state.backendName())
                .put("inheritFromParent", local.inheritFromParent())
                .put("localAssignments", VertxJsonBridge.toVertx(local.toJson()).getJsonArray("localAssignments"))
                .put("effectiveAssignments", effectiveArr)
                .put("updatedAt", local.updatedAt().toString())
                .put("updatedBy", local.updatedBy())
                .put("isCentralAdmin", adminCtx.isCentralAdmin())
                .put("callerCanEdit", callerCanEdit)
                .put("callerScopeId", matchingScope.map(DepartmentScope::scopeId).orElse(""))
                .put("callerScopeGroupsOnly", matchingScope.map(DepartmentScope::groupsOnly).orElse(false))
                .put("callerScopePrefixes", new JsonArray(matchingScope.map(DepartmentScope::groupPrefixes).orElse(List.of())));

        Optional<NativeAclSyncPort> nativePort = adminAuth.findActiveNativeAclPort();
        resp.put("nativeSyncSupported", nativePort.isPresent());
        resp.put("nativeSourceOfTruth", nativePort.isPresent());
        boolean wantNative = nativePort.isPresent()
                && !"false".equalsIgnoreCase(ctx.request().getParam("includeNative"));
        if (wantNative) {
            try {
                JsonObject nativeAcl = VertxJsonBridge.toVertx(nativePort.get().inspectNativeAcl(principal, path));
                enrichNativePermissions(nativeAcl, state.listRoles(), adminCtx, matchingScope.orElse(null));
                resp.put("nativeAcl", nativeAcl);
                resp.put("drift", computeNativeDrift(local, nativeAcl));
            } catch (Exception e) {
                resp.put("nativeAclError", e.getMessage());
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, resp);
    }

    public void saveDirectNativeAcl(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        NativeAclSyncPort nativePort = adminAuth.findActiveNativeAclPort()
                .orElseThrow(() -> DavException.badRequest("Directe FileNet CPE ACL-bewerking vereist de FileNet-backend."));
        DavPath path = RestContentApiHandler.parsePathParam(ctx, body.getString("path", "/"));
        String reason = Optional.ofNullable(body.getString("reason")).orElse("").trim();
        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        DepartmentScope matchingScope = adminAuth.enforceScopeAccess(adminCtx, path);

        JsonObject beforeNative = VertxJsonBridge.toVertx(nativePort.inspectNativeAcl(principal, path));
        adminAuth.enforceDualPathWriteAcl(principal, adminCtx, beforeNative, path);

        boolean beforeInherit = !Boolean.FALSE.equals(beforeNative.getBoolean("inheritParentPermissions", Boolean.TRUE));
        boolean nextInherit = path.isRoot()
                ? false
                : !Boolean.FALSE.equals(body.getBoolean("inheritParentPermissions", beforeInherit));

        JsonArray rawEntries = body.getJsonArray("directPermissions", new JsonArray());
        List<NativeAclSyncPort.NativePermissionEntry> finalEntries = buildGuardedDirectEntries(
                adminCtx, matchingScope, beforeNative, rawEntries
        );

        JsonObject afterNative = VertxJsonBridge.toVertx(nativePort.saveDirectNativeAcl(principal, path, nextInherit, finalEntries));
        AppStateStore state = stateRegistry.active();
        enrichNativePermissions(afterNative, state.listRoles(), adminCtx, matchingScope);

        String action = (beforeInherit && !nextInherit)
                ? "BREAK_INHERITANCE"
                : ((!beforeInherit && nextInherit) ? "RESTORE_INHERITANCE" : "SAVE_NATIVE_ACL");
        String summary = "FileNet CPE ACL opgeslagen (overerving=" + (nextInherit ? "AAN" : "UIT")
                + ", directe regels=" + finalEntries.size() + ")";
        adminAuth.recordAudit(
                principal,
                action,
                path.value(),
                matchingScope != null ? matchingScope.scopeId() : "",
                reason,
                summary,
                compactAuditSnapshot(beforeNative),
                compactAuditSnapshot(afterNative)
        );

        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("path", path.value())
                .put("action", action)
                .put("nativeAcl", afterNative));
    }

    public void linkDocumentsToSecurityFolder(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        NativeAclSyncPort nativePort = adminAuth.findActiveNativeAclPort()
                .orElseThrow(() -> DavException.badRequest("SecurityFolder koppelen vereist de FileNet-backend."));
        DavPath path = RestContentApiHandler.parsePathParam(ctx, body.getString("path", "/"));
        boolean recursive = Boolean.TRUE.equals(body.getBoolean("recursive", false));
        boolean dryRun = !Boolean.FALSE.equals(body.getBoolean("dryRun", true));
        String reason = Optional.ofNullable(body.getString("reason")).orElse("").trim();

        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        DepartmentScope matchingScope = adminAuth.enforceScopeAccess(adminCtx, path);
        if (!dryRun) {
            JsonObject currentNative = VertxJsonBridge.toVertx(nativePort.inspectNativeAcl(principal, path));
            adminAuth.enforceDualPathWriteAcl(principal, adminCtx, currentNative, path);
        }

        JsonObject result = VertxJsonBridge.toVertx(nativePort.linkDocumentsToSecurityFolder(principal, path, recursive, dryRun));
        if (!dryRun) {
            adminAuth.recordAudit(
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
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, result);
    }

    public void scanSubtreeNativeAcls(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        NativeAclSyncPort nativePort = adminAuth.findActiveNativeAclPort()
                .orElseThrow(() -> DavException.badRequest("Subtree-scan vereist de FileNet-backend."));
        DavPath rootPath = DavPath.of(body.getString("rootPath", "/"));
        int maxFolders = Math.max(1, Math.min(body.getInteger("maxFolders", 500), 2000));
        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        if (!adminCtx.isCentralAdmin()) {
            adminAuth.enforceScopeAccess(adminCtx, rootPath);
        }
        JsonObject scan = VertxJsonBridge.toVertx(nativePort.scanSubtreeNativeAcls(principal, rootPath, maxFolders));
        List<RoleDefinition> allRoles = stateRegistry.active().listRoles();
        JsonArray folders = scan.getJsonArray("folders", new JsonArray());
        for (int i = 0; i < folders.size(); i++) {
            JsonObject folderObj = folders.getJsonObject(i);
            if (folderObj != null) {
                enrichNativePermissions(
                        folderObj,
                        allRoles,
                        adminCtx,
                        adminCtx.findScopeForPath(DavPath.of(folderObj.getString("path", "/"))).orElse(null)
                );
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, scan);
    }

    public void listAclAuditLog(RoutingContext ctx, GatewayPrincipal principal) {
        String pathPrefix = Optional.ofNullable(ctx.request().getParam("pathPrefix")).orElse("").trim();
        String actor = Optional.ofNullable(ctx.request().getParam("actor")).orElse("").trim();
        int limit = RestContentApiHandler.parseIntParam(ctx, "limit", 100, 1, 500);
        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        adminAuth.requireAnyAdmin(adminCtx, "Alleen ECM- of afdelingsbeheerders mogen de ACL audit-log inzien.");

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
            out.add(VertxJsonBridge.toVertx(entry.toJson()));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("total", out.size())
                .put("entries", out));
    }

    public void saveNodeAcl(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, body.getString("path", "/"));
        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        DepartmentScope scope = adminAuth.enforceScopeAccess(adminCtx, path);
        boolean inherit = body.getBoolean("inheritFromParent", !path.isRoot());
        List<AclAssignment> localAssignments = new ArrayList<>();
        JsonArray arr = body.getJsonArray("localAssignments");
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                JsonObject item = arr.getJsonObject(i);
                if (item != null) {
                    JsonObject cleaned = item.copy();
                    cleaned.remove("inheritedFrom");
                    localAssignments.add(AclAssignment.fromJson(VertxJsonBridge.toJackson(cleaned)));
                }
            }
        }
        AppStateStore state = stateRegistry.active();
        Optional<NodeAcl> before = state.findNodeAcl(path);
        NodeAcl saved = state.saveNodeAcl(new NodeAcl(
                path, inherit, localAssignments, Instant.now(), principal.userId()
        ));

        adminAuth.recordAudit(
                principal,
                "SAVE_GATEWAY_ACL",
                path.value(),
                scope != null ? scope.scopeId() : "",
                Optional.ofNullable(body.getString("reason")).orElse(""),
                "Gateway ACL opgeslagen (inherit=" + inherit + ", regels=" + localAssignments.size() + ")",
                before.map(n -> VertxJsonBridge.toVertx(n.toJson())).orElse(new JsonObject()),
                VertxJsonBridge.toVertx(saved.toJson())
        );

        JsonObject resp = new JsonObject()
                .put("ok", true)
                .put("acl", VertxJsonBridge.toVertx(saved.toJson()));

        if (Boolean.TRUE.equals(body.getBoolean("syncNative", false))) {
            Optional<NativeAclSyncPort> nativePort = adminAuth.findActiveNativeAclPort();
            if (nativePort.isPresent()) {
                resp.put("nativeSync", VertxJsonBridge.toVertx(
                        nativePort.get().syncToNativeAcl(principal, path, saved, state.listRoles())));
            } else {
                resp.put("nativeSync", new JsonObject()
                        .put("ok", false)
                        .put("reason", "Active backend does not expose native ACL sync"));
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, resp);
    }

    public void deleteNodeAcl(RoutingContext ctx, GatewayPrincipal principal) {
        DavPath path = RestContentApiHandler.parsePathParam(ctx, "/");
        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        DepartmentScope scope = adminAuth.enforceScopeAccess(adminCtx, path);
        AppStateStore state = stateRegistry.active();
        Optional<NodeAcl> before = state.findNodeAcl(path);
        state.deleteNodeAcl(path);
        if (before.isPresent()) {
            adminAuth.recordAudit(
                    principal,
                    "DELETE_GATEWAY_ACL",
                    path.value(),
                    scope != null ? scope.scopeId() : "",
                    "",
                    "Lokale Gateway ACL verwijderd op " + path.value(),
                    VertxJsonBridge.toVertx(before.get().toJson()),
                    new JsonObject()
            );
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("ok", true)
                .put("path", path.value()));
    }

    public void simulate(RoutingContext ctx, GatewayPrincipal principal, JsonObject body) {
        adminAuth.requireAnyAdmin(principal, "Alleen ECM- of afdelingsbeheerders mogen de rechtensimulator gebruiken.");
        DavPath path = DavPath.of(body.getString("path", "/"));
        String testUserId = body.getString("userId", principal.userId());
        Set<String> testRoles = AdminAuthorizationService.parseStringSet(body.getJsonArray("roles"));
        Set<String> testGroups = new LinkedHashSet<>(AdminAuthorizationService.parseStringSet(body.getJsonArray("groups")));

        List<String> resolvedDirectoryGroups = List.of();
        if (Boolean.TRUE.equals(body.getBoolean("resolveDirectoryGroups", false))
                && testUserId != null && !testUserId.isBlank()) {
            Optional<NativeAclSyncPort> nativePort = adminAuth.findActiveNativeAclPort();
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
        JsonObject out = VertxJsonBridge.toVertx(result.toJson())
                .put("resolvedDirectoryGroups", resolvedArr)
                .put("effectiveGroups", effectiveGroupsArr)
                .put("contentDownloadLimitPerMin", dlQuota.limitPerMinute())
                .put("contentDownloadProfile", dlQuota.profileLabel());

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

        Optional<NativeAclSyncPort> nativePort = adminAuth.findActiveNativeAclPort();
        out.put("nativeSourceOfTruth", nativePort.isPresent());
        if (nativePort.isPresent()) {
            try {
                JsonObject nativeAcl = VertxJsonBridge.toVertx(nativePort.get().inspectNativeAcl(principal, path));
                boolean isFolder = !"Document".equalsIgnoreCase(nativeAcl.getString("objectType", "Folder"));
                JsonObject nativeEval = VertxJsonBridge.toVertx(FileNetAccessMaskDecoder.evaluateEffectiveMask(
                        VertxJsonBridge.toJackson(nativeAcl.getJsonArray("permissions", new JsonArray())),
                        isFolder,
                        testUserId,
                        testGroups,
                        nativeAcl.getString("owner", ""),
                        nativeAcl.getString("creator", "")
                ));
                out.put("nativeEvaluation", nativeEval);
            } catch (Exception e) {
                out.put("nativeEvaluationError", e.getMessage());
            }
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, out);
    }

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

        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        DepartmentScope targetScope = adminAuth.enforceScopeAccess(adminCtx, dstPath);
        adminAuth.enforceScopeAccess(adminCtx, srcPath);

        Optional<NativeAclSyncPort> nativePortOpt = adminAuth.findActiveNativeAclPort();
        if (nativePortOpt.isPresent()) {
            NativeAclSyncPort nativePort = nativePortOpt.get();
            JsonObject srcNative = VertxJsonBridge.toVertx(nativePort.inspectNativeAcl(principal, srcPath));
            JsonObject dstNative = VertxJsonBridge.toVertx(nativePort.inspectNativeAcl(principal, dstPath));
            if (!dryRun) {
                adminAuth.enforceDualPathWriteAcl(principal, adminCtx, dstNative, dstPath);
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
                JsonObject afterNative = VertxJsonBridge.toVertx(nativePort.saveDirectNativeAcl(principal, dstPath, nextInherit, mergedEntries));
                adminAuth.recordAudit(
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
                .put("acl", VertxJsonBridge.toVertx(candidate.toJson()));

        if (!dryRun) {
            state.saveNodeAcl(candidate);
            adminAuth.recordAudit(
                    principal,
                    "COPY_ACL",
                    dstPath.value(),
                    targetScope != null ? targetScope.scopeId() : "",
                    reason,
                    "Gateway ACL gekopieerd van " + srcPath.value() + " naar " + dstPath.value(),
                    VertxJsonBridge.toVertx(dstExisting.toJson()),
                    VertxJsonBridge.toVertx(candidate.toJson())
            );
            if (syncNative) {
                adminAuth.findActiveNativeAclPort().ifPresent(port ->
                        resp.put("nativeSync", VertxJsonBridge.toVertx(
                                port.syncToNativeAcl(principal, dstPath, candidate, state.listRoles()))));
            }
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
        String fromKey = AdminAuthorizationService.normalizeGroupKey(fromGroup);
        String toKey = AdminAuthorizationService.normalizeGroupKey(toGroup);
        if (fromKey.equals(toKey)) {
            throw DavException.badRequest("fromGroup and toGroup refer to the same group");
        }
        DavPath rootPath = DavPath.of(rawRoot);
        boolean dryRun = !Boolean.FALSE.equals(body.getBoolean("dryRun", true));
        boolean syncNative = Boolean.TRUE.equals(body.getBoolean("syncNative", false));
        String reason = Optional.ofNullable(body.getString("reason")).orElse("").trim();

        AdminContext adminCtx = adminAuth.resolveAdminContext(principal);
        DepartmentScope scope = adminAuth.enforceScopeAccess(adminCtx, rootPath);

        Optional<NativeAclSyncPort> nativePortOpt = adminAuth.findActiveNativeAclPort();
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
            JsonObject scan = VertxJsonBridge.toVertx(nativePort.scanSubtreeNativeAcls(principal, rootPath, 500));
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
                    if (AdminAuthorizationService.normalizeGroupKey(e.granteeName()).equals(fromKey)) {
                        changed = true;
                        countOnNode++;
                        replacedEntries++;
                        NativeAclSyncPort.NativePermissionEntry candidate = new NativeAclSyncPort.NativePermissionEntry(
                                toGroup, e.accessType(), e.accessMask(), e.inheritableDepth()
                        );
                        boolean exists = updated.stream().anyMatch(x ->
                                AdminAuthorizationService.normalizeGroupKey(x.granteeName()).equals(toKey)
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
                        adminAuth.enforceDualPathWriteAcl(principal, adminCtx, folderObj, folderPath);
                        boolean inherit = !Boolean.FALSE.equals(folderObj.getBoolean("inheritParentPermissions", Boolean.TRUE));
                        JsonObject after = VertxJsonBridge.toVertx(nativePort.saveDirectNativeAcl(principal, folderPath, inherit, updated));
                        adminAuth.recordAudit(
                                principal,
                                "REPLACE_GROUP",
                                folderPath.value(),
                                scope != null ? scope.scopeId() : "",
                                reason,
                                "Groep '" + fromGroup + "' vervangen door '" + toGroup + "' (" + countOnNode + " regel(s))",
                                compactAuditSnapshot(folderObj),
                                compactAuditSnapshot(after)
                        );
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
        Optional<NativeAclSyncPort> nativePort = syncNative ? adminAuth.findActiveNativeAclPort() : Optional.empty();

        JsonArray affected = new JsonArray();
        int replacedEntries = 0;
        for (NodeAcl acl : state.listNodeAcls()) {
            if (!AdminAuthorizationService.isPathWithinSubtree(acl.path().value(), rootPath.value())) {
                continue;
            }
            boolean changed = false;
            int countOnNode = 0;
            List<AclAssignment> updated = new ArrayList<>();
            for (AclAssignment a : acl.localAssignments()) {
                if (a.granteeType() == AclAssignment.GranteeType.GROUP
                        && AdminAuthorizationService.normalizeGroupKey(a.grantee()).equals(fromKey)) {
                    changed = true;
                    countOnNode++;
                    replacedEntries++;
                    boolean alreadyExists = updated.stream().anyMatch(e ->
                            e.granteeType() == AclAssignment.GranteeType.GROUP
                                    && AdminAuthorizationService.normalizeGroupKey(e.grantee()).equals(toKey)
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
                    adminAuth.recordAudit(
                            principal,
                            "REPLACE_GROUP",
                            acl.path().value(),
                            scope != null ? scope.scopeId() : "",
                            reason,
                            "Gateway groep '" + fromGroup + "' vervangen door '" + toGroup + "'",
                            VertxJsonBridge.toVertx(acl.toJson()),
                            VertxJsonBridge.toVertx(saved.toJson())
                    );
                    nativePort.ifPresent(port ->
                            item.put("nativeSync", VertxJsonBridge.toVertx(
                                    port.syncToNativeAcl(principal, acl.path(), saved, allRoles))));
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
        adminAuth.enforceScopeAccess(adminAuth.resolveAdminContext(principal), rootPath);
        String format = Optional.ofNullable(ctx.request().getParam("format")).orElse("json").trim().toLowerCase(Locale.ROOT);

        Optional<NativeAclSyncPort> nativePortOpt = adminAuth.findActiveNativeAclPort();
        if (nativePortOpt.isPresent()) {
            JsonObject scan = VertxJsonBridge.toVertx(nativePortOpt.get().scanSubtreeNativeAcls(principal, rootPath, 500));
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
                        JsonObject decoded = p.getJsonObject("decodedMask");
                        if (decoded == null) {
                            decoded = VertxJsonBridge.toVertx(FileNetAccessMaskDecoder.decode(mask, true));
                        }
                        JsonObject roleMatch = VertxJsonBridge.toVertx(
                                FileNetAccessMaskDecoder.matchRolePreset(mask, true, depth, roles));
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
                .filter(acl -> AdminAuthorizationService.isPathWithinSubtree(acl.path().value(), rootPath.value()))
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
            entries.add(VertxJsonBridge.toVertx(acl.toJson()));
        }
        RestApiRouterRegistrar.sendJson(ctx, 200, new JsonObject()
                .put("rootPath", rootPath.value())
                .put("generatedAt", Instant.now().toString())
                .put("totalNodesWithCustomAcl", matching.size())
                .put("brokenInheritanceCount", brokenInheritanceCount)
                .put("totalLocalAssignments", totalAssignments)
                .put("nodes", entries));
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
                    directNativeGrantees.add(AdminAuthorizationService.extractShortGroupName(g).toLowerCase(Locale.ROOT));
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
            String key = AdminAuthorizationService.extractShortGroupName(a.grantee()).toLowerCase(Locale.ROOT);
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
            JsonObject roleMatch = VertxJsonBridge.toVertx(
                    FileNetAccessMaskDecoder.matchRolePreset(mask, isFolder, depth, roleCatalog));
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
                JsonObject decoded = p.getJsonObject("decodedMask");
                if (decoded == null) {
                    decoded = VertxJsonBridge.toVertx(FileNetAccessMaskDecoder.decode(mask, true));
                }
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
