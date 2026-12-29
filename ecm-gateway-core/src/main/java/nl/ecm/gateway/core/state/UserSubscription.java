package nl.ecm.gateway.core.state;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.json.CoreJson;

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

    public ObjectNode toJson() {
        ObjectNode obj = CoreJson.objectNode()
                .put("userId", userId)
                .put("nodeId", nodeId)
                .put("nodePath", nodePath)
                .put("createdAt", createdAt.toString());
        obj.set("eventTypes", CoreJson.stringArray(eventTypes));
        return obj;
    }

    public static UserSubscription fromJson(ObjectNode json) {
        List<String> events = new ArrayList<>();
        ArrayNode arr = CoreJson.getArray(json, "eventTypes");
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                String e = CoreJson.getStringAt(arr, i);
                if (e != null && !e.isBlank()) {
                    events.add(e.trim().toUpperCase(Locale.ROOT));
                }
            }
        }
        String ts = CoreJson.getString(json, "createdAt");
        return new UserSubscription(
                CoreJson.getString(json, "userId"),
                CoreJson.getString(json, "nodeId"),
                CoreJson.getString(json, "nodePath"),
                events,
                (ts == null || ts.isBlank()) ? Instant.now() : Instant.parse(ts.trim())
        );
    }
}
