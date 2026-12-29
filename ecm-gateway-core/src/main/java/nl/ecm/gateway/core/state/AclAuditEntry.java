package nl.ecm.gateway.core.state;

import java.time.Instant;
import java.util.UUID;

import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.json.CoreJson;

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
        ObjectNode beforeState,
        ObjectNode afterState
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
        beforeState = CoreJson.copy(beforeState);
        afterState = CoreJson.copy(afterState);
    }

    public ObjectNode toJson() {
        ObjectNode obj = CoreJson.objectNode()
                .put("auditId", auditId)
                .put("timestamp", timestamp.toString())
                .put("actor", actor)
                .put("authMode", authMode)
                .put("action", action)
                .put("path", path)
                .put("scopeId", scopeId)
                .put("reason", reason)
                .put("summary", summary);
        obj.set("beforeState", beforeState);
        obj.set("afterState", afterState);
        return obj;
    }

    public static AclAuditEntry fromJson(ObjectNode json) {
        Instant ts = Instant.now();
        String rawTs = CoreJson.getString(json, "timestamp");
        if (rawTs != null && !rawTs.isBlank()) {
            try {
                ts = Instant.parse(rawTs);
            } catch (Exception ignored) {
            }
        }
        return new AclAuditEntry(
                CoreJson.getString(json, "auditId", ""),
                ts,
                CoreJson.getString(json, "actor", "unknown"),
                CoreJson.getString(json, "authMode", ""),
                CoreJson.getString(json, "action", "UNKNOWN"),
                CoreJson.getString(json, "path", "/"),
                CoreJson.getString(json, "scopeId", ""),
                CoreJson.getString(json, "reason", ""),
                CoreJson.getString(json, "summary", ""),
                CoreJson.getObjectOrEmpty(json, "beforeState"),
                CoreJson.getObjectOrEmpty(json, "afterState")
        );
    }
}
