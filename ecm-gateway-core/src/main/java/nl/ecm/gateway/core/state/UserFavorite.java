package nl.ecm.gateway.core.state;

import java.time.Instant;

import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavPath;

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

    public JsonObject toJson() {
        return new JsonObject()
                .put("userId", userId)
                .put("nodeId", nodeId)
                .put("nodePath", nodePath)
                .put("label", label)
                .put("collection", collection)
                .put("createdAt", createdAt.toString());
    }

    public static UserFavorite fromJson(JsonObject json) {
        String ts = json.getString("createdAt");
        return new UserFavorite(
                json.getString("userId"),
                json.getString("nodeId"),
                json.getString("nodePath"),
                json.getString("label"),
                Boolean.TRUE.equals(json.getBoolean("collection", false)),
                (ts == null || ts.isBlank()) ? Instant.now() : Instant.parse(ts.trim())
        );
    }
}
