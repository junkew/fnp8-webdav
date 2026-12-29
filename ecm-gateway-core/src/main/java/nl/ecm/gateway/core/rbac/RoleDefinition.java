package nl.ecm.gateway.core.rbac;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.json.CoreJson;

/**
 * Configurable business role profile mapping a stable {@code roleId} to mutable UI presentation
 * metadata (label, shortCode, symbol, color), IBM ISVD / Active Directory / Keycloak group bindings,
 * per-role binary content-download DLP rate limit, and fine-grained {@link EcmCapability} scopes.
 */
public record RoleDefinition(
        String roleId,
        String label,
        String shortCode,
        String symbol,
        String color,
        String description,
        boolean platformRole,
        Map<EcmCapability, CapabilityScope> capabilities,
        List<String> boundGroups,
        int contentDownloadRateLimitPerMin
) {

    public RoleDefinition(
            String roleId,
            String label,
            String shortCode,
            String symbol,
            String color,
            String description,
            boolean platformRole,
            Map<EcmCapability, CapabilityScope> capabilities
    ) {
        this(roleId, label, shortCode, symbol, color, description, platformRole, capabilities, List.of(), -1);
    }

    public RoleDefinition {
        if (roleId == null || roleId.isBlank()) {
            throw new IllegalArgumentException("roleId is required");
        }
        roleId = roleId.trim();
        label = (label == null || label.isBlank()) ? roleId : label.trim();
        shortCode = (shortCode == null || shortCode.isBlank()) ? roleId.toUpperCase() : shortCode.trim();
        symbol = (symbol == null || symbol.isBlank()) ? "●" : symbol.trim();
        color = (color == null || color.isBlank()) ? "#475569" : color.trim();
        description = description == null ? "" : description.trim();
        EnumMap<EcmCapability, CapabilityScope> copy = new EnumMap<>(EcmCapability.class);
        if (capabilities != null) {
            for (Map.Entry<EcmCapability, CapabilityScope> e : capabilities.entrySet()) {
                if (e.getKey() != null && e.getValue() != null && e.getValue() != CapabilityScope.NONE) {
                    copy.put(e.getKey(), sanitizeScope(e.getKey(), e.getValue()));
                }
            }
        }
        capabilities = Collections.unmodifiableMap(copy);
        List<String> cleanGroups = new ArrayList<>();
        if (boundGroups != null) {
            for (String g : boundGroups) {
                if (g != null && !g.isBlank()) {
                    cleanGroups.add(g.trim());
                }
            }
        }
        boundGroups = List.copyOf(cleanGroups);
        if (contentDownloadRateLimitPerMin < 0) {
            contentDownloadRateLimitPerMin = copy.containsKey(EcmCapability.CONTENT_READ) ? 120 : 0;
        }
    }

    public boolean grantsFolder(EcmCapability cap) {
        CapabilityScope scope = capabilities.getOrDefault(cap, CapabilityScope.NONE);
        return cap.appliesToFolder() && scope.includesFolder();
    }

    public boolean grantsDocument(EcmCapability cap) {
        CapabilityScope scope = capabilities.getOrDefault(cap, CapabilityScope.NONE);
        return cap.appliesToDocument() && scope.includesDocument();
    }

    public boolean hasAnyFolderAccess() {
        for (EcmCapability cap : capabilities.keySet()) {
            if (grantsFolder(cap)) {
                return true;
            }
        }
        return false;
    }

    public boolean hasDocumentContentAccess() {
        return grantsDocument(EcmCapability.CONTENT_READ);
    }

    /**
     * Computes the IBM FileNet P8 {@code AccessRight} bitmask equivalent for this role.
     */
    public int toFileNetAccessMask(boolean forFolder) {
        int mask = 0;
        for (Map.Entry<EcmCapability, CapabilityScope> e : capabilities.entrySet()) {
            boolean applies = forFolder ? grantsFolder(e.getKey()) : grantsDocument(e.getKey());
            if (applies) {
                mask |= e.getKey().fileNetAccessMask();
            }
        }
        return mask;
    }

    public ObjectNode toJson() {
        ObjectNode capsObj = CoreJson.objectNode();
        for (Map.Entry<EcmCapability, CapabilityScope> e : capabilities.entrySet()) {
            capsObj.put(e.getKey().name(), e.getValue().name());
        }
        ArrayNode groupsArr = CoreJson.stringArray(boundGroups);
        int folderMask = toFileNetAccessMask(true);
        int documentMask = toFileNetAccessMask(false);
        ObjectNode obj = CoreJson.objectNode()
                .put("roleId", roleId)
                .put("label", label)
                .put("shortCode", shortCode)
                .put("symbol", symbol)
                .put("color", color)
                .put("description", description)
                .put("platformRole", platformRole)
                .put("contentDownloadRateLimitPerMin", contentDownloadRateLimitPerMin)
                .put("hasFolderAccess", hasAnyFolderAccess())
                .put("hasDocumentContentAccess", hasDocumentContentAccess())
                .put("fileNetFolderMask", folderMask)
                .put("fileNetDocumentMask", documentMask);
        obj.set("boundGroups", groupsArr);
        obj.set("decodedFolderMask", FileNetAccessMaskDecoder.decode(folderMask, true));
        obj.set("decodedDocumentMask", FileNetAccessMaskDecoder.decode(documentMask, false));
        obj.set("capabilities", capsObj);
        return obj;
    }

    public static RoleDefinition fromJson(ObjectNode json) {
        EnumMap<EcmCapability, CapabilityScope> caps = new EnumMap<>(EcmCapability.class);
        ObjectNode capsObj = CoreJson.getObject(json, "capabilities");
        if (capsObj != null) {
            Iterator<String> names = capsObj.fieldNames();
            while (names.hasNext()) {
                String key = names.next();
                try {
                    EcmCapability cap = EcmCapability.parse(key);
                    CapabilityScope scope = CapabilityScope.parse(CoreJson.getString(capsObj, key));
                    if (scope != CapabilityScope.NONE) {
                        caps.put(cap, scope);
                    }
                } catch (IllegalArgumentException ignored) {
                    // Ignore unknown future capability keys gracefully
                }
            }
        }
        List<String> groups = new ArrayList<>();
        ArrayNode groupsArr = CoreJson.getArray(json, "boundGroups");
        if (groupsArr != null) {
            for (int i = 0; i < groupsArr.size(); i++) {
                String g = CoreJson.getStringAt(groupsArr, i);
                if (g != null && !g.isBlank()) {
                    groups.add(g.trim());
                }
            }
        }
        int dlLimit = CoreJson.getInt(json, "contentDownloadRateLimitPerMin", -1);
        return new RoleDefinition(
                CoreJson.getString(json, "roleId"),
                CoreJson.getString(json, "label"),
                CoreJson.getString(json, "shortCode"),
                CoreJson.getString(json, "symbol"),
                CoreJson.getString(json, "color"),
                CoreJson.getString(json, "description", ""),
                CoreJson.getBoolean(json, "platformRole", false),
                caps,
                groups,
                dlLimit
        );
    }

    private static CapabilityScope sanitizeScope(EcmCapability cap, CapabilityScope requested) {
        boolean f = cap.appliesToFolder() && requested.includesFolder();
        boolean d = cap.appliesToDocument() && requested.includesDocument();
        if (f && d) {
            return CapabilityScope.BOTH;
        }
        if (f) {
            return CapabilityScope.FOLDER_ONLY;
        }
        if (d) {
            return CapabilityScope.DOCUMENT_ONLY;
        }
        return CapabilityScope.NONE;
    }
}
