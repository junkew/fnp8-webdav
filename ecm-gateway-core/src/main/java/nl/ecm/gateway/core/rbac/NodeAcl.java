package nl.ecm.gateway.core.rbac;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavPath;

/**
 * Node-level ACL specification stored per ECM folder/document path, supporting top-down inheritance
 * (matching IBM FileNet P8 and NTFS semantics) with explicit inheritance break.
 */
public record NodeAcl(
        DavPath path,
        boolean inheritFromParent,
        List<AclAssignment> localAssignments,
        Instant updatedAt,
        String updatedBy
) {

    public NodeAcl {
        path = path == null ? DavPath.ROOT : path;
        localAssignments = localAssignments == null ? List.of() : List.copyOf(localAssignments);
        updatedAt = updatedAt == null ? Instant.now() : updatedAt;
        updatedBy = (updatedBy == null || updatedBy.isBlank()) ? "system" : updatedBy.trim();
    }

    public static NodeAcl inheritDefault(DavPath path) {
        return new NodeAcl(path, !path.isRoot(), List.of(), Instant.now(), "system");
    }

    public JsonObject toJson() {
        JsonArray arr = new JsonArray();
        for (AclAssignment a : localAssignments) {
            arr.add(a.toJson());
        }
        return new JsonObject()
                .put("path", path.value())
                .put("inheritFromParent", inheritFromParent)
                .put("localAssignments", arr)
                .put("updatedAt", updatedAt.toString())
                .put("updatedBy", updatedBy);
    }

    public static NodeAcl fromJson(JsonObject json) {
        DavPath path = DavPath.of(json.getString("path", "/"));
        boolean inherit = json.getBoolean("inheritFromParent", !path.isRoot());
        List<AclAssignment> list = new ArrayList<>();
        JsonArray arr = json.getJsonArray("localAssignments");
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                JsonObject item = arr.getJsonObject(i);
                if (item != null) {
                    list.add(AclAssignment.fromJson(item));
                }
            }
        }
        String updRaw = json.getString("updatedAt");
        Instant upd = (updRaw == null || updRaw.isBlank()) ? Instant.now() : Instant.parse(updRaw.trim());
        return new NodeAcl(path, inherit, list, upd, json.getString("updatedBy", "system"));
    }
}
