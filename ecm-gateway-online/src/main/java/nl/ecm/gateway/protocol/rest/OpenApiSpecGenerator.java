package nl.ecm.gateway.protocol.rest;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.config.GatewayConfig;

/**
 * Generates the OpenAPI 3.0.3 JSON specification for the ECM Gateway REST/JSON v1 API so external
 * portals (such as {@code ecm-admin-portal} React/TypeScript UI) can inspect or code-generate
 * strongly typed clients.
 */
final class OpenApiSpecGenerator {

    private OpenApiSpecGenerator() {
    }

    static JsonObject buildSpec(GatewayConfig config) {
        JsonObject paths = new JsonObject()
                .put("/api/v1/info", op("get", "Gateway & caller info", "System"))
                .put("/api/v1/search", op("get", "Fast server-side search (FileNet SearchSQL or gateway tree scan)", "Content"))
                .put("/api/v1/nodes", new JsonObject()
                        .put("get", singleOp("Get node metadata, policy, and effective permissions", "Content"))
                        .put("delete", singleOp("Delete folder or document", "Content")))
                .put("/api/v1/nodes/children", op("get", "List paginated children with ACL role badges", "Content"))
                .put("/api/v1/nodes/tree", op("get", "Compact folder hierarchy tree with policy & role badges", "Content"))
                .put("/api/v1/nodes/folder", op("post", "Create folder (supports smart '@' naming conventions)", "Content"))
                .put("/api/v1/nodes/content", new JsonObject()
                        .put("get", singleOp("Read/download document binary content", "Content"))
                        .put("put", singleOp("Upload/update document binary content", "Content")))
                .put("/api/v1/nodes/versions", op("get", "List document version history", "Content"))
                .put("/api/v1/nodes/policy", new JsonObject()
                        .put("get", singleOp("Read FolderWritePolicy", "Content"))
                        .put("put", singleOp("Update FolderWritePolicy", "Content")))
                .put("/api/v1/capabilities", op("get", "List all 23 atomic ECM capabilities grouped in 5 domains", "RBAC"))
                .put("/api/v1/roles", op("get", "List configurable role definitions (symbols, colors, capabilities)", "RBAC"))
                .put("/api/v1/roles/{roleId}", new JsonObject()
                        .put("put", singleOp("Create or update a role definition without code release", "RBAC"))
                        .put("delete", singleOp("Delete a role definition", "RBAC")))
                .put("/api/v1/roles/reset", op("post", "Reset default 8-role Separation-of-Duties catalog", "RBAC"))
                .put("/api/v1/acl", new JsonObject()
                        .put("get", singleOp("Read local & inherited ACL assignments for a path", "RBAC"))
                        .put("put", singleOp("Save node ACL (optional native FileNet CPE sync)", "RBAC"))
                        .put("delete", singleOp("Remove local ACL overrides on a path", "RBAC")))
                .put("/api/v1/acl/simulate", op("post", "Simulate effective permissions ('Test as user...')", "RBAC"))
                .put("/api/v1/favorites", new JsonObject()
                        .put("get", singleOp("List caller's personal favorites (PostgreSQL/Filesystem AppStateStore)", "UserState"))
                        .put("post", singleOp("Pin a node as favorite", "UserState"))
                        .put("delete", singleOp("Remove a favorite", "UserState")))
                .put("/api/v1/subscriptions", new JsonObject()
                        .put("get", singleOp("List caller's notification subscriptions", "UserState"))
                        .put("post", singleOp("Subscribe to node events", "UserState"))
                        .put("delete", singleOp("Unsubscribe from node events", "UserState")));

        return new JsonObject()
                .put("openapi", "3.0.3")
                .put("info", new JsonObject()
                        .put("title", "ECM Gateway REST/JSON v1 API")
                        .put("version", "0.1.0-SNAPSHOT")
                        .put("description", "Protocol-agnostic REST/JSON Content, RBAC/ACL, and User App State API "
                                + "(active ECM backend: " + config.backend()
                                + ", active AppStateStore: " + config.state().backend() + ")."))
                .put("components", new JsonObject()
                        .put("securitySchemes", new JsonObject()
                                .put("bearerAuth", new JsonObject()
                                        .put("type", "http")
                                        .put("scheme", "bearer")
                                        .put("bearerFormat", "JWT"))))
                .put("security", new JsonArray().add(new JsonObject().put("bearerAuth", new JsonArray())))
                .put("paths", paths);
    }

    private static JsonObject op(String method, String summary, String tag) {
        return new JsonObject().put(method, singleOp(summary, tag));
    }

    private static JsonObject singleOp(String summary, String tag) {
        return new JsonObject()
                .put("summary", summary)
                .put("tags", new JsonArray().add(tag))
                .put("responses", new JsonObject()
                        .put("200", new JsonObject().put("description", "OK"))
                        .put("401", new JsonObject().put("description", "Unauthorized"))
                        .put("403", new JsonObject().put("description", "Forbidden")));
    }
}
