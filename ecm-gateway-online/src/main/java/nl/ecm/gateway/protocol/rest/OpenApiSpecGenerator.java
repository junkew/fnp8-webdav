package nl.ecm.gateway.protocol.rest;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.config.GatewayConfig;

/**
 * Generates the complete OpenAPI 3.1.0 JSON specification covering all 35 REST/JSON v1 endpoints
 * registered in {@link RestApiRouterRegistrar}, complete with reusable {@code components.schemas}
 * for strongly typed portal / enterprise API-gateway integration.
 */
public final class OpenApiSpecGenerator {

    private OpenApiSpecGenerator() {
    }

    public static JsonObject buildSpec(GatewayConfig config) {
        JsonObject paths = new JsonObject()
                // System & Auth
                .put("/api/v1/openapi.json", op("get", "OpenAPI 3.1.0 JSON contract", "System", "GenericObject", null))
                .put("/api/v1/info", op("get", "Gateway capabilities, active backends, and caller identity", "System", "GatewayInfo", null))
                .put("/api/v1/auth/webdav-token", new JsonObject()
                        .put("get", singleOp("Issue short revocable WebDAV Phantom Token (ecm_dav_...) & mount details", "System", "WebDavTokenInfo", null))
                        .put("delete", singleOp("Revoke all active WebDAV Phantom Tokens for caller", "System", "OkResponse", null)))

                // Search & FileNet CBR
                .put("/api/v1/search", op("get", "Server-side search (FileNet CPE native CBR/SearchSQL or tree scan)", "Search", "SearchResult", null))
                .put("/api/v1/search/filenet/cbr-status", op("get", "Inspect FileNet P8 native CBR OpenSearch configuration (central admin)", "Search", "GenericObject", null))
                .put("/api/v1/search/filenet/setup-cbr", op("post", "Configure FileNet P8 native CBR OpenSearch cluster & index area (central admin)", "Search", "GenericObject", "GenericObject"))

                // Content & Structure
                .put("/api/v1/nodes", new JsonObject()
                        .put("get", singleOp("Get node metadata, policy, and effective permissions", "Content", "NodeSummary", null))
                        .put("delete", singleOp("Delete folder or document", "Content", "OkResponse", null)))
                .put("/api/v1/nodes/children", op("get", "List paginated children with ACL role badges", "Content", "GenericObject", null))
                .put("/api/v1/nodes/tree", op("get", "Bounded folder hierarchy tree with policy & role badges", "Content", "TreeNode", null))
                .put("/api/v1/nodes/folder", op("post", "Create folder (supports smart '@' naming conventions)", "Content", "OkResponse", "CreateFolderRequest"))
                .put("/api/v1/nodes/content", new JsonObject()
                        .put("get", singleOp("Stream/download document binary content (enforces DLP & rate limits)", "Content", "BinaryStream", null))
                        .put("put", singleOp("Stream/upload document binary content", "Content", "OkResponse", "BinaryStream")))
                .put("/api/v1/nodes/versions", op("get", "List document version history", "Content", "GenericObject", null))
                .put("/api/v1/nodes/policy", new JsonObject()
                        .put("get", singleOp("Read FolderWritePolicy & DLP settings", "Content", "FolderPolicy", null))
                        .put("put", singleOp("Update FolderWritePolicy & DLP settings (audited)", "Content", "OkResponse", "FolderPolicy")))

                // Admin Context, Capabilities, Directory, Scopes & Roles
                .put("/api/v1/admin/context", op("get", "Resolve caller's central/delegated admin privileges and allowed scopes", "RBAC", "AdminContext", null))
                .put("/api/v1/capabilities", op("get", "List all atomic ECM capabilities and FileNet bitmask definitions", "RBAC", "GenericObject", null))
                .put("/api/v1/directory/groups", op("get", "Unified live AD/ISVD + RBAC group governance overview", "Directory", "GenericObject", null))
                .put("/api/v1/directory/users", op("get", "Unified live AD/ISVD + ACL user directory lookup", "Directory", "GenericObject", null))
                .put("/api/v1/directory/users/groups", op("get", "Resolve live AD/ISVD group memberships for a user", "Directory", "GenericObject", null))
                .put("/api/v1/scopes", op("get", "List delegated department administration scopes", "RBAC", "GenericObject", null))
                .put("/api/v1/scopes/{scopeId}", new JsonObject()
                        .put("put", singleOp("Create or update a delegated department scope (central admin, audited)", "RBAC", "OkResponse", "DepartmentScope"))
                        .put("delete", singleOp("Delete a delegated department scope (central admin, audited)", "RBAC", "OkResponse", null)))
                .put("/api/v1/roles", op("get", "List configurable role definitions", "RBAC", "GenericObject", null))
                .put("/api/v1/roles/{roleId}", new JsonObject()
                        .put("put", singleOp("Create or update a role definition (central admin, audited)", "RBAC", "OkResponse", "RoleDefinition"))
                        .put("delete", singleOp("Delete a role definition (central admin, audited)", "RBAC", "OkResponse", null)))
                .put("/api/v1/roles/reset", op("post", "Reset default Separation-of-Duties role catalog (central admin, audited)", "RBAC", "OkResponse", null))

                // ACL Management, Direct CPE Source-of-Truth, Simulation & Governance
                .put("/api/v1/acl", new JsonObject()
                        .put("get", singleOp("Read local, inherited, and live native FileNet CPE ACLs", "ACL", "NodeAclResponse", null))
                        .put("put", singleOp("Save gateway node ACL with optional native sync (audited)", "ACL", "OkResponse", "NodeAclRequest"))
                        .put("delete", singleOp("Remove local gateway ACL override (audited)", "ACL", "OkResponse", null)))
                .put("/api/v1/acl/native", op("put", "Write direct FileNet CPE Source-of-Truth ACL with delegated guardrails (audited)", "ACL", "OkResponse", "NativeAclRequest"))
                .put("/api/v1/acl/link-documents", op("post", "Link documents to parent FileNet SecurityFolder (dry-run or batched execute)", "ACL", "GenericObject", "GenericObject"))
                .put("/api/v1/acl/scan-subtree", op("post", "On-demand paged FileNet CPE subtree ACL scan", "ACL", "GenericObject", "GenericObject"))
                .put("/api/v1/acl/simulate", op("post", "Simulate effective permissions ('Test as user...')", "ACL", "GenericObject", "SimulateAclRequest"))
                .put("/api/v1/acl/copy", op("post", "Copy ACL between folders (dry-run or execute, audited)", "ACL", "GenericObject", "GenericObject"))
                .put("/api/v1/acl/replace-group", op("post", "Replace AD/ISVD group across subtree ACLs (dry-run or execute, audited)", "ACL", "GenericObject", "GenericObject"))
                .put("/api/v1/acl/audit", op("get", "Export subtree ACL compliance audit report (JSON or CSV)", "ACL", "GenericObject", null))
                .put("/api/v1/acl/audit-log", op("get", "Query Before/After ACL & RBAC change audit log", "ACL", "GenericObject", null))

                // User App State
                .put("/api/v1/favorites", new JsonObject()
                        .put("get", singleOp("List caller's personal favorites", "UserState", "GenericObject", null))
                        .put("post", singleOp("Pin a node as favorite", "UserState", "OkResponse", "UserFavoriteRequest"))
                        .put("delete", singleOp("Remove a favorite", "UserState", "OkResponse", null)))
                .put("/api/v1/subscriptions", new JsonObject()
                        .put("get", singleOp("List caller's notification subscriptions", "UserState", "GenericObject", null))
                        .put("post", singleOp("Subscribe to node events", "UserState", "OkResponse", "UserSubscriptionRequest"))
                        .put("delete", singleOp("Unsubscribe from node events", "UserState", "OkResponse", null)))

                // OASIS OData v4 / Microsoft Graph Files & Folders
                .put("/graph/v1.0/$metadata", op("get", "OASIS OData v4 CSDL XML metadata document", "ODataGraph", "GenericObject", null))
                .put("/graph/v1.0/$batch", op("post", "Execute up to 20 Graph OData JSON batch requests (supports dependsOn)", "ODataGraph", "GenericObject", "ODataBatchRequest"))
                .put("/graph/v1.0/drives", op("get", "List available ECM drives (default ObjectStore & DepartmentScopes)", "ODataGraph", "GenericObject", null))
                .put("/graph/v1.0/drives/{driveId}/root/children", new JsonObject()
                        .put("get", singleOp("List drive root children with OData v4 $filter/$orderby/$select/$top/$count", "ODataGraph", "GenericObject", null))
                        .put("post", singleOp("Create folder or item in drive root (supports conflictBehavior)", "ODataGraph", "GenericObject", "GenericObject")))
                .put("/graph/v1.0/drives/{driveId}/items/{itemId}", new JsonObject()
                        .put("get", singleOp("Get driveItem by stable FileNet GUID (supports $expand=listItem,versions,permissions,children)", "ODataGraph", "GenericObject", null))
                        .put("patch", singleOp("Rename or move driveItem (supports If-Match ETag concurrency)", "ODataGraph", "GenericObject", "GenericObject"))
                        .put("delete", singleOp("Delete driveItem (enforces WebDAV/WOPI locks & If-Match)", "ODataGraph", "OkResponse", null)))
                .put("/graph/v1.0/drives/{driveId}/items/{itemId}/content", new JsonObject()
                        .put("get", singleOp("Stream/download driveItem binary content (enforces DLP & rate limits)", "ODataGraph", "BinaryStream", null))
                        .put("put", singleOp("Stream/upload driveItem binary content", "ODataGraph", "GenericObject", "BinaryStream")))
                .put("/graph/v1.0/drives/{driveId}/root/delta", op("get", "Incremental OData delta sync with @odata.deltaLink token", "ODataGraph", "GenericObject", null))
                .put("/graph/v1.0/uploadSessions/{sessionId}", new JsonObject()
                        .put("get", singleOp("Inspect resumable upload session progress", "ODataGraph", "GenericObject", null))
                        .put("put", singleOp("Upload Content-Range chunk (stateless multi-pod PostgreSQL when active)", "ODataGraph", "GenericObject", "BinaryStream"))
                        .put("delete", singleOp("Cancel resumable upload session", "ODataGraph", "OkResponse", null)))

                // SharePoint 2013/2016 On-Premise & SharePoint Online Compatibility Facade
                .put("/_api/contextinfo", op("post", "SharePoint 2013/2016 FormDigestValue context bootstrap", "SharePointCompat", "GenericObject", null))
                .put("/_api/web", op("get", "SharePoint Web metadata (OData v3 Verbose & v4)", "SharePointCompat", "GenericObject", null))
                .put("/_api/web/Folders", new JsonObject()
                        .put("get", singleOp("List root folders (SharePoint OData v3/v4)", "SharePointCompat", "GenericObject", null))
                        .put("post", singleOp("Create folder by ServerRelativeUrl", "SharePointCompat", "GenericObject", "GenericObject")))
                .put("/_api/web/Lists", op("get", "List SharePoint Document Libraries mapped to ECM root & DepartmentScopes", "SharePointCompat", "GenericObject", null))
                .put("/_api/web/Lists/GetByTitle('{title}')/Items", op("get", "Query Document Library list items with $filter/$expand=File,Folder", "SharePointCompat", "GenericObject", null));

        String backend = config != null ? config.backend() : "unknown";
        String stateBackend = (config != null && config.state() != null) ? config.state().backend() : "unknown";

        return new JsonObject()
                .put("openapi", "3.1.0")
                .put("info", new JsonObject()
                        .put("title", "ECM Gateway REST/JSON v1 API")
                        .put("version", "0.1.0-SNAPSHOT")
                        .put("description", "Protocol-agnostic REST/JSON Content, RBAC/ACL, Governance, Search, and User App State API "
                                + "(active ECM backend: " + backend + ", active AppStateStore: " + stateBackend + ")."))
                .put("components", new JsonObject()
                        .put("securitySchemes", new JsonObject()
                                .put("bearerAuth", new JsonObject()
                                        .put("type", "http")
                                        .put("scheme", "bearer")
                                        .put("bearerFormat", "JWT"))
                                .put("oidcSessionCookie", new JsonObject()
                                        .put("type", "apiKey")
                                        .put("in", "cookie")
                                        .put("name", "ECM_OIDC_SESSION")))
                        .put("schemas", buildSchemas()))
                .put("security", new JsonArray()
                        .add(new JsonObject().put("bearerAuth", new JsonArray()))
                        .add(new JsonObject().put("oidcSessionCookie", new JsonArray())))
                .put("paths", paths);
    }

    private static JsonObject buildSchemas() {
        return new JsonObject()
                .put("ErrorResponse", objSchema(
                        prop("ok", "boolean"),
                        prop("status", "integer"),
                        prop("error", "string"),
                        prop("code", "string")))
                .put("OkResponse", objSchema(prop("ok", "boolean")))
                .put("GenericObject", new JsonObject().put("type", "object").put("additionalProperties", true))
                .put("ODataBatchRequest", objSchema(prop("requests", "array")))
                .put("BinaryStream", new JsonObject().put("type", "string").put("format", "binary"))
                .put("GatewayInfo", objSchema(
                        prop("service", "string"),
                        prop("apiVersion", "string"),
                        prop("ecmBackend", "string"),
                        prop("ecmReadOnly", "boolean"),
                        prop("supportsVersioning", "boolean"),
                        prop("stateBackend", "string"),
                        prop("rbacEnforced", "boolean"),
                        prop("oidcConfigured", "boolean")))
                .put("WebDavTokenInfo", objSchema(
                        prop("ok", "boolean"),
                        prop("userId", "string"),
                        prop("token", "string"),
                        prop("webdavUnc", "string"),
                        prop("powerShellSnippet", "string")))
                .put("AdminContext", objSchema(
                        prop("userId", "string"),
                        prop("displayName", "string"),
                        prop("isCentralAdmin", "boolean"),
                        prop("isDelegatedAdmin", "boolean"),
                        prop("canManageRoles", "boolean"),
                        prop("canManageScopes", "boolean"),
                        prop("nativeSourceOfTruth", "boolean")))
                .put("NodeSummary", objSchema(
                        prop("path", "string"),
                        prop("name", "string"),
                        prop("id", "string"),
                        prop("collection", "boolean"),
                        prop("etag", "string"),
                        prop("lastModifiedAt", "string")))
                .put("TreeNode", objSchema(
                        prop("path", "string"),
                        prop("name", "string"),
                        prop("collection", "boolean"),
                        prop("documentCount", "integer"),
                        prop("truncated", "boolean")))
                .put("CreateFolderRequest", objSchema(
                        prop("parentPath", "string"),
                        prop("name", "string")))
                .put("FolderPolicy", objSchema(
                        prop("path", "string"),
                        prop("allowFiles", "boolean"),
                        prop("allowSubfolders", "boolean"),
                        prop("blockDownload", "boolean"),
                        prop("maxFileSizeMb", "integer"),
                        prop("reason", "string")))
                .put("RoleDefinition", objSchema(
                        prop("roleId", "string"),
                        prop("label", "string"),
                        prop("shortCode", "string"),
                        prop("description", "string"),
                        prop("contentDownloadRateLimitPerMin", "integer")))
                .put("DepartmentScope", objSchema(
                        prop("scopeId", "string"),
                        prop("label", "string"),
                        prop("rootPath", "string"),
                        prop("groupsOnly", "boolean")))
                .put("NodeAclResponse", objSchema(
                        prop("path", "string"),
                        prop("inheritFromParent", "boolean"),
                        prop("nativeSyncSupported", "boolean"),
                        prop("callerCanEdit", "boolean")))
                .put("NodeAclRequest", objSchema(
                        prop("path", "string"),
                        prop("inheritFromParent", "boolean"),
                        prop("syncNative", "boolean")))
                .put("NativeAclRequest", objSchema(
                        prop("path", "string"),
                        prop("inheritParentPermissions", "boolean"),
                        prop("reason", "string")))
                .put("SimulateAclRequest", objSchema(
                        prop("path", "string"),
                        prop("userId", "string"),
                        prop("resolveDirectoryGroups", "boolean")))
                .put("SearchResult", objSchema(
                        prop("query", "string"),
                        prop("basePath", "string"),
                        prop("engine", "string"),
                        prop("durationMs", "integer"),
                        prop("totalHits", "integer"),
                        prop("truncated", "boolean")))
                .put("UserFavoriteRequest", objSchema(
                        prop("path", "string"),
                        prop("label", "string")))
                .put("UserSubscriptionRequest", objSchema(
                        prop("path", "string")));
    }

    private static JsonObject objSchema(JsonObject... entries) {
        JsonObject props = new JsonObject();
        for (JsonObject entry : entries) {
            props.mergeIn(entry);
        }
        return new JsonObject().put("type", "object").put("properties", props);
    }

    private static JsonObject prop(String name, String type) {
        return new JsonObject().put(name, new JsonObject().put("type", type));
    }

    private static JsonObject op(String method, String summary, String tag, String responseSchema, String requestSchema) {
        return new JsonObject().put(method, singleOp(summary, tag, responseSchema, requestSchema));
    }

    private static JsonObject singleOp(String summary, String tag, String responseSchema, String requestSchema) {
        JsonObject op = new JsonObject()
                .put("summary", summary)
                .put("tags", new JsonArray().add(tag));
        if (requestSchema != null) {
            String mediaType = "BinaryStream".equals(requestSchema) ? "application/octet-stream" : "application/json";
            op.put("requestBody", new JsonObject()
                    .put("required", true)
                    .put("content", new JsonObject().put(mediaType, new JsonObject()
                            .put("schema", new JsonObject().put("$ref", "#/components/schemas/" + requestSchema)))));
        }
        String respMedia = "BinaryStream".equals(responseSchema) ? "application/octet-stream" : "application/json";
        op.put("responses", new JsonObject()
                .put("200", new JsonObject()
                        .put("description", "OK")
                        .put("content", new JsonObject().put(respMedia, new JsonObject()
                                .put("schema", new JsonObject().put("$ref", "#/components/schemas/" + responseSchema)))))
                .put("401", new JsonObject().put("description", "Unauthorized")
                        .put("content", errorContent()))
                .put("403", new JsonObject().put("description", "Forbidden")
                        .put("content", errorContent())));
        return op;
    }

    private static JsonObject errorContent() {
        return new JsonObject().put("application/json", new JsonObject()
                .put("schema", new JsonObject().put("$ref", "#/components/schemas/ErrorResponse")));
    }
}
