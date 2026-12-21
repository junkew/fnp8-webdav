package nl.ecm.gateway.core.rbac;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;

/**
 * Single ACL role assignment binding an AD/ISVD group or user to a configurable {@code roleId},
 * with optional per-node {@code extraAllow} / {@code explicitDeny} overrides and expiration.
 */
public record AclAssignment(
        String grantee,
        GranteeType granteeType,
        String roleId,
        Set<EcmCapability> extraAllow,
        Set<EcmCapability> explicitDeny,
        Instant expiresAt,
        String inheritedFrom,
        Integer inheritableDepth
) {

    public AclAssignment(
            String grantee,
            GranteeType granteeType,
            String roleId,
            Set<EcmCapability> extraAllow,
            Set<EcmCapability> explicitDeny,
            Instant expiresAt,
            String inheritedFrom
    ) {
        this(grantee, granteeType, roleId, extraAllow, explicitDeny, expiresAt, inheritedFrom, null);
    }

    public enum GranteeType {
        GROUP,
        USER;

        public static GranteeType parse(String raw) {
            if (raw == null || raw.isBlank()) {
                return GROUP;
            }
            return GranteeType.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        }
    }

    public AclAssignment {
        if (grantee == null || grantee.isBlank()) {
            throw new IllegalArgumentException("grantee is required");
        }
        if (roleId == null || roleId.isBlank()) {
            throw new IllegalArgumentException("roleId is required");
        }
        grantee = grantee.trim();
        granteeType = granteeType == null ? GranteeType.GROUP : granteeType;
        roleId = roleId.trim();
        extraAllow = copyCapabilities(extraAllow);
        explicitDeny = copyCapabilities(explicitDeny);
        inheritedFrom = (inheritedFrom == null || inheritedFrom.isBlank()) ? null : inheritedFrom.trim();
        if (inheritableDepth != null && inheritableDepth != 0 && inheritableDepth != 1 && inheritableDepth != -1) {
            inheritableDepth = -1;
        }
    }

    public boolean isInherited() {
        return inheritedFrom != null;
    }

    public boolean isExpired(Instant now) {
        return expiresAt != null && now != null && now.isAfter(expiresAt);
    }

    public AclAssignment asInheritedFrom(String sourcePath) {
        return new AclAssignment(
                grantee, granteeType, roleId, extraAllow, explicitDeny, expiresAt, sourcePath, inheritableDepth
        );
    }

    public JsonObject toJson() {
        JsonArray allowArr = new JsonArray();
        extraAllow.forEach(c -> allowArr.add(c.name()));
        JsonArray denyArr = new JsonArray();
        explicitDeny.forEach(c -> denyArr.add(c.name()));
        JsonObject obj = new JsonObject()
                .put("grantee", grantee)
                .put("granteeType", granteeType.name())
                .put("roleId", roleId)
                .put("extraAllow", allowArr)
                .put("explicitDeny", denyArr)
                .put("inherited", isInherited());
        if (inheritedFrom != null) {
            obj.put("inheritedFrom", inheritedFrom);
        }
        if (expiresAt != null) {
            obj.put("expiresAt", expiresAt.toString());
        }
        if (inheritableDepth != null) {
            obj.put("inheritableDepth", inheritableDepth);
            obj.put("inheritableDepthLabel", FileNetAccessMaskDecoder.describeDepth(inheritableDepth));
        }
        return obj;
    }

    public static AclAssignment fromJson(JsonObject json) {
        Set<EcmCapability> allow = parseCapArray(json.getJsonArray("extraAllow"));
        Set<EcmCapability> deny = parseCapArray(json.getJsonArray("explicitDeny"));
        String expRaw = json.getString("expiresAt");
        Instant exp = (expRaw == null || expRaw.isBlank()) ? null : Instant.parse(expRaw.trim());
        Integer depth = json.containsKey("inheritableDepth") && json.getValue("inheritableDepth") != null
                ? json.getInteger("inheritableDepth")
                : null;
        return new AclAssignment(
                json.getString("grantee"),
                GranteeType.parse(json.getString("granteeType")),
                json.getString("roleId"),
                allow,
                deny,
                exp,
                json.getString("inheritedFrom"),
                depth
        );
    }

    private static Set<EcmCapability> copyCapabilities(Set<EcmCapability> src) {
        if (src == null || src.isEmpty()) {
            return Set.of();
        }
        EnumSet<EcmCapability> copy = EnumSet.noneOf(EcmCapability.class);
        copy.addAll(src);
        return Collections.unmodifiableSet(copy);
    }

    private static Set<EcmCapability> parseCapArray(JsonArray arr) {
        if (arr == null || arr.isEmpty()) {
            return Set.of();
        }
        EnumSet<EcmCapability> set = EnumSet.noneOf(EcmCapability.class);
        for (int i = 0; i < arr.size(); i++) {
            String name = arr.getString(i);
            if (name != null && !name.isBlank()) {
                try {
                    set.add(EcmCapability.parse(name));
                } catch (IllegalArgumentException ignored) {
                    // Ignore unknown capability names gracefully
                }
            }
        }
        return set;
    }
}
