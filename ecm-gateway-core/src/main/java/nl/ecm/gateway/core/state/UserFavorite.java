package nl.ecm.gateway.core.state;

import java.time.Instant;

import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.json.CoreJson;

/**
 * Per-user favorite/pinned ECM node stored strictly in the external App State Store (Filesystem or
 * PostgreSQL) by stable node GUID — never polluting FileNet P8 ObjectStore at 10,000+ user scale.
 */
public record UserFavorite(
        String userId,
        String nodeId,
        String nodePath,
        String label,
        boolean collection,
        Instant createdAt
) {

    public UserFavorite {
        if (userId == null || userId.isBlank()) {
            throw new IllegalArgumentException("userId is required");
        }
        if (nodePath == null || nodePath.isBlank()) {
            throw new IllegalArgumentException("nodePath is required");
        }
        userId = userId.trim();
        nodePath = DavPath.of(nodePath).value();
        nodeId = (nodeId == null || nodeId.isBlank()) ? nodePath : nodeId.trim();
        label = (label == null || label.isBlank()) ? nodePath : label.trim();
        createdAt = createdAt == null ? Instant.now() : createdAt;
    }

    public ObjectNode toJson() {
        return CoreJson.objectNode()
                .put("userId", userId)
                .put("nodeId", nodeId)
                .put("nodePath", nodePath)
                .put("label", label)
                .put("collection", collection)
                .put("createdAt", createdAt.toString());
    }

    public static UserFavorite fromJson(ObjectNode json) {
        String ts = CoreJson.getString(json, "createdAt");
        return new UserFavorite(
                CoreJson.getString(json, "userId"),
                CoreJson.getString(json, "nodeId"),
                CoreJson.getString(json, "nodePath"),
                CoreJson.getString(json, "label"),
                CoreJson.getBoolean(json, "collection", false),
                (ts == null || ts.isBlank()) ? Instant.now() : Instant.parse(ts.trim())
        );
    }
}
