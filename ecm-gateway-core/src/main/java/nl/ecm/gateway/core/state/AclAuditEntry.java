package nl.ecm.gateway.core.state;

import java.time.Instant;
import java.util.UUID;

import io.vertx.core.json.JsonObject;

/**
 * Immutable compliance audit log entry capturing before/after FileNet CPE ACL or Gateway policy
 * mutations performed through the Admin Portal or REST API.
 */
public record AclAuditEntry(
        String auditId,
        Instant timestamp,
        String actor,
        String authMode,
        String action,
        String path,
        String scopeId,
        String reason,
        String summary,
        JsonObject beforeState,
        JsonObject afterState
) {

    public AclAuditEntry {
        auditId = (auditId == null || auditId.isBlank()) ? UUID.randomUUID().toString() : auditId.trim();
        timestamp = timestamp == null ? Instant.now() : timestamp;
        actor = (actor == null || actor.isBlank()) ? "unknown" : actor.trim();
        authMode = authMode == null ? "" : authMode.trim();
        action = (action == null || action.isBlank()) ? "UNKNOWN" : action.trim();
        path = (path == null || path.isBlank()) ? "/" : path.trim();
        scopeId = scopeId == null ? "" : scopeId.trim();
        reason = reason == null ? "" : reason.trim();
        summary = summary == null ? "" : summary.trim();
        beforeState = beforeState == null ? new JsonObject() : beforeState.copy();
        afterState = afterState == null ? new JsonObject() : afterState.copy();
    }

    public JsonObject toJson() {
        return new JsonObject()
                .put("auditId", auditId)
                .put("timestamp", timestamp.toString())
                .put("actor", actor)
                .put("authMode", authMode)
                .put("action", action)
                .put("path", path)
                .put("scopeId", scopeId)
                .put("reason", reason)
                .put("summary", summary)
                .put("beforeState", beforeState)
                .put("afterState", afterState);
    }

    public static AclAuditEntry fromJson(JsonObject json) {
        Instant ts = Instant.now();
        String rawTs = json.getString("timestamp");
        if (rawTs != null && !rawTs.isBlank()) {
            try {
                ts = Instant.parse(rawTs);
            } catch (Exception ignored) {
            }
        }
        return new AclAuditEntry(
                json.getString("auditId", ""),
                ts,
                json.getString("actor", "unknown"),
                json.getString("authMode", ""),
                json.getString("action", "UNKNOWN"),
                json.getString("path", "/"),
                json.getString("scopeId", ""),
                json.getString("reason", ""),
                json.getString("summary", ""),
                json.getJsonObject("beforeState", new JsonObject()),
                json.getJsonObject("afterState", new JsonObject())
        );
    }
}
