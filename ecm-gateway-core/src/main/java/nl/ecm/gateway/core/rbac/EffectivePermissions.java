package nl.ecm.gateway.core.rbac;

import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.json.CoreJson;

/**
 * Computed effective permissions for a caller on a specific ECM path, including matched roles,
 * allowed folder/document capabilities, explicit denials, and an audit explanation trace for the
 * admin "Test as user..." simulator.
 */
public record EffectivePermissions(
        DavPath path,
        String userId,
        boolean aclConfiguredOnHierarchy,
        List<String> matchedRoleIds,
        Set<EcmCapability> folderCapabilities,
        Set<EcmCapability> documentCapabilities,
        Set<EcmCapability> deniedCapabilities,
        List<String> trace
) {

    public EffectivePermissions {
        path = path == null ? DavPath.ROOT : path;
        userId = userId == null ? "anonymous" : userId;
        matchedRoleIds = matchedRoleIds == null ? List.of() : List.copyOf(matchedRoleIds);
        folderCapabilities = copySet(folderCapabilities);
        documentCapabilities = copySet(documentCapabilities);
        deniedCapabilities = copySet(deniedCapabilities);
        trace = trace == null ? List.of() : List.copyOf(trace);
    }

    public boolean allows(EcmCapability capability, boolean isFolder) {
        if (capability == null || deniedCapabilities.contains(capability)) {
            return false;
        }
        return isFolder ? folderCapabilities.contains(capability) : documentCapabilities.contains(capability);
    }

    public ObjectNode toJson() {
        ArrayNode roles = CoreJson.stringArray(matchedRoleIds);
        ArrayNode fCaps = CoreJson.arrayNode();
        folderCapabilities.forEach(c -> fCaps.add(c.name()));
        ArrayNode dCaps = CoreJson.arrayNode();
        documentCapabilities.forEach(c -> dCaps.add(c.name()));
        ArrayNode denied = CoreJson.arrayNode();
        deniedCapabilities.forEach(c -> denied.add(c.name()));
        ArrayNode traceArr = CoreJson.stringArray(trace);

        ObjectNode obj = CoreJson.objectNode()
                .put("path", path.value())
                .put("userId", userId)
                .put("aclConfiguredOnHierarchy", aclConfiguredOnHierarchy);
        obj.set("matchedRoleIds", roles);
        obj.set("folderCapabilities", fCaps);
        obj.set("documentCapabilities", dCaps);
        obj.set("deniedCapabilities", denied);
        obj.set("trace", traceArr);
        return obj;
    }

    private static Set<EcmCapability> copySet(Set<EcmCapability> src) {
        if (src == null || src.isEmpty()) {
            return Set.of();
        }
        EnumSet<EcmCapability> copy = EnumSet.noneOf(EcmCapability.class);
        copy.addAll(src);
        return Collections.unmodifiableSet(copy);
    }
}
