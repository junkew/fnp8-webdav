package nl.ecm.gateway.core.state;

import java.time.Instant;
import java.util.List;
import java.util.Locale;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavPath;

/**
 * Per-user notification subscription on an ECM folder or document stored in the App State Store.
 */
public record UserSubscription(
        String userId,
        String nodeId,
        String nodePath,
        List<String> eventTypes,
        Instant createdAt
) {

    public static final List<String> DEFAULT_EVENTS = List.of("CREATED", "UPDATED", "VERSIONED", "DELETED");

    public UserSubscription {
        if (userId == null || userId.isBlank()) {
            throw new IllegalArgumentException("userId is required");
        }
        if (nodePath == null || nodePath.isBlank()) {
            throw new IllegalArgumentException("nodePath is required");
        }
        userId = userId.trim();
        nodePath = DavPath.of(nodePath).value();
        nodeId = (nodeId == null || nodeId.isBlank()) ? nodePath : nodeId.trim();
        eventTypes = (eventTypes == null || eventTypes.isEmpty()) ? DEFAULT_EVENTS : List.copyOf(eventTypes);
        createdAt = createdAt == null ? Instant.now() : createdAt;
    }

    public JsonObject toJson() {
        JsonArray arr = new JsonArray();
        eventTypes.forEach(arr::add);
        return new JsonObject()
                .put("userId", userId)
                .put("nodeId", nodeId)
                .put("nodePath", nodePath)
                .put("eventTypes", arr)
                .put("createdAt", createdAt.toString());
    }

    public static UserSubscription fromJson(JsonObject json) {
        List<String> events = new java.util.ArrayList<>();
        JsonArray arr = json.getJsonArray("eventTypes");
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                String e = arr.getString(i);
                if (e != null && !e.isBlank()) {
                    events.add(e.trim().toUpperCase(Locale.ROOT));
                }
            }
        }
        String ts = json.getString("createdAt");
        return new UserSubscription(
                json.getString("userId"),
                json.getString("nodeId"),
                json.getString("nodePath"),
                events,
                (ts == null || ts.isBlank()) ? Instant.now() : Instant.parse(ts.trim())
        );
    }
}
