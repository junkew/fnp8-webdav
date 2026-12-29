package nl.ecm.gateway.core.rbac;

import java.time.Instant;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.json.CoreJson;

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

    public ObjectNode toJson() {
        ArrayNode allowArr = CoreJson.arrayNode();
        extraAllow.forEach(c -> allowArr.add(c.name()));
        ArrayNode denyArr = CoreJson.arrayNode();
        explicitDeny.forEach(c -> denyArr.add(c.name()));
        ObjectNode obj = CoreJson.objectNode()
                .put("grantee", grantee)
                .put("granteeType", granteeType.name())
                .put("roleId", roleId)
                .put("inherited", isInherited());
        obj.set("extraAllow", allowArr);
        obj.set("explicitDeny", denyArr);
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

    public static AclAssignment fromJson(ObjectNode json) {
        Set<EcmCapability> allow = parseCapArray(CoreJson.getArray(json, "extraAllow"));
        Set<EcmCapability> deny = parseCapArray(CoreJson.getArray(json, "explicitDeny"));
        String expRaw = CoreJson.getString(json, "expiresAt");
        Instant exp = (expRaw == null || expRaw.isBlank()) ? null : Instant.parse(expRaw.trim());
        Integer depth = CoreJson.getInteger(json, "inheritableDepth");
        return new AclAssignment(
                CoreJson.getString(json, "grantee"),
                GranteeType.parse(CoreJson.getString(json, "granteeType")),
                CoreJson.getString(json, "roleId"),
                allow,
                deny,
                exp,
                CoreJson.getString(json, "inheritedFrom"),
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

    private static Set<EcmCapability> parseCapArray(ArrayNode arr) {
        if (arr == null || arr.isEmpty()) {
            return Set.of();
        }
        EnumSet<EcmCapability> set = EnumSet.noneOf(EcmCapability.class);
        for (int i = 0; i < arr.size(); i++) {
            String name = CoreJson.getStringAt(arr, i);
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
