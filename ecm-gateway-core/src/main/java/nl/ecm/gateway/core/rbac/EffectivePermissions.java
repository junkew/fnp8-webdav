package nl.ecm.gateway.core.rbac;

import java.util.Collections;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavPath;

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

    public JsonObject toJson() {
        JsonArray roles = new JsonArray();
        matchedRoleIds.forEach(roles::add);
        JsonArray fCaps = new JsonArray();
        folderCapabilities.forEach(c -> fCaps.add(c.name()));
        JsonArray dCaps = new JsonArray();
        documentCapabilities.forEach(c -> dCaps.add(c.name()));
        JsonArray denied = new JsonArray();
        deniedCapabilities.forEach(c -> denied.add(c.name()));
        JsonArray traceArr = new JsonArray();
        trace.forEach(traceArr::add);

        return new JsonObject()
                .put("path", path.value())
                .put("userId", userId)
                .put("aclConfiguredOnHierarchy", aclConfiguredOnHierarchy)
                .put("matchedRoleIds", roles)
                .put("folderCapabilities", fCaps)
                .put("documentCapabilities", dCaps)
                .put("deniedCapabilities", denied)
                .put("trace", traceArr);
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
