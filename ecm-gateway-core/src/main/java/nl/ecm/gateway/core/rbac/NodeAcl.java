package nl.ecm.gateway.core.rbac;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.json.CoreJson;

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

    public ObjectNode toJson() {
        ArrayNode arr = CoreJson.arrayNode();
        for (AclAssignment a : localAssignments) {
            arr.add(a.toJson());
        }
        ObjectNode obj = CoreJson.objectNode()
                .put("path", path.value())
                .put("inheritFromParent", inheritFromParent)
                .put("updatedAt", updatedAt.toString())
                .put("updatedBy", updatedBy);
        obj.set("localAssignments", arr);
        return obj;
    }

    public static NodeAcl fromJson(ObjectNode json) {
        DavPath path = DavPath.of(CoreJson.getString(json, "path", "/"));
        boolean inherit = CoreJson.getBoolean(json, "inheritFromParent", !path.isRoot());
        List<AclAssignment> list = new ArrayList<>();
        ArrayNode arr = CoreJson.getArray(json, "localAssignments");
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                ObjectNode item = CoreJson.getObjectAt(arr, i);
                if (item != null) {
                    list.add(AclAssignment.fromJson(item));
                }
            }
        }
        String updRaw = CoreJson.getString(json, "updatedAt");
        Instant upd = (updRaw == null || updRaw.isBlank()) ? Instant.now() : Instant.parse(updRaw.trim());
        return new NodeAcl(path, inherit, list, upd, CoreJson.getString(json, "updatedBy", "system"));
    }
}
