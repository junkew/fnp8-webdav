package nl.ecm.gateway.core.state;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.json.CoreJson;

/**
 * Delegated department/subtree administration scope stored in {@link AppStateStore}.
 *
 * <p>Allows large enterprise deployments (1,000–2,000+ AD/ISVD groups, 20,000+ users, 4–8 folder
 * levels) to scope folder trees, group pickers, and delegated administrators to a department
 * subtree and its naming-convention group prefixes (e.g. {@code GG_ECM_FIN_}, {@code FN_}).
 */
public record DepartmentScope(
        String scopeId,
        String label,
        String rootPath,
        List<String> groupPrefixes,
        List<String> delegatedAdminGroups,
        String description,
        Instant updatedAt,
        boolean groupsOnly
) {

    public DepartmentScope(
            String scopeId,
            String label,
            String rootPath,
            List<String> groupPrefixes,
            List<String> delegatedAdminGroups,
            String description,
            Instant updatedAt
    ) {
        this(scopeId, label, rootPath, groupPrefixes, delegatedAdminGroups, description, updatedAt, false);
    }

    public DepartmentScope {
        scopeId = normalizeId(scopeId);
        label = (label == null || label.isBlank()) ? scopeId : label.trim();
        rootPath = DavPath.of(rootPath == null || rootPath.isBlank() ? "/" : rootPath).value();
        groupPrefixes = sanitizeList(groupPrefixes);
        delegatedAdminGroups = sanitizeList(delegatedAdminGroups);
        description = description == null ? "" : description.trim();
        updatedAt = updatedAt == null ? Instant.now() : updatedAt;
    }

    public boolean containsPath(DavPath target) {
        if (target == null) {
            return false;
        }
        if ("/".equals(rootPath)) {
            return true;
        }
        String p = target.value();
        return p.equals(rootPath) || p.startsWith(rootPath + "/");
    }

    public boolean matchesGroupPrefix(String granteeName) {
        if (granteeName == null || granteeName.isBlank()) {
            return false;
        }
        if (groupPrefixes.isEmpty()) {
            return true;
        }
        String lower = granteeName.trim().toLowerCase(Locale.ROOT);
        for (String prefix : groupPrefixes) {
            if (lower.startsWith(prefix.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    public ObjectNode toJson() {
        ObjectNode obj = CoreJson.objectNode()
                .put("scopeId", scopeId)
                .put("label", label)
                .put("rootPath", rootPath)
                .put("description", description)
                .put("groupsOnly", groupsOnly)
                .put("updatedAt", updatedAt.toString());
        obj.set("groupPrefixes", CoreJson.stringArray(groupPrefixes));
        obj.set("delegatedAdminGroups", CoreJson.stringArray(delegatedAdminGroups));
        return obj;
    }

    public static DepartmentScope fromJson(ObjectNode json) {
        String id = CoreJson.getString(json, "scopeId", "");
        String label = CoreJson.getString(json, "label", id);
        String rootPath = CoreJson.getString(json, "rootPath", "/");
        List<String> prefixes = readStringList(CoreJson.getArray(json, "groupPrefixes"));
        List<String> admins = readStringList(CoreJson.getArray(json, "delegatedAdminGroups"));
        String desc = CoreJson.getString(json, "description", "");
        boolean groupsOnly = CoreJson.getBoolean(json, "groupsOnly", false);
        Instant updated = Instant.now();
        String rawTs = CoreJson.getString(json, "updatedAt");
        if (rawTs != null && !rawTs.isBlank()) {
            try {
                updated = Instant.parse(rawTs);
            } catch (Exception ignored) {
            }
        }
        return new DepartmentScope(id, label, rootPath, prefixes, admins, desc, updated, groupsOnly);
    }

    private static String normalizeId(String raw) {
        String s = raw == null ? "" : raw.trim().toLowerCase(Locale.ROOT);
        String cleaned = s.replaceAll("[^a-z0-9_-]", "_");
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("scopeId is required");
        }
        return cleaned;
    }

    private static List<String> sanitizeList(List<String> input) {
        if (input == null || input.isEmpty()) {
            return List.of();
        }
        Set<String> dedup = new LinkedHashSet<>();
        for (String item : input) {
            if (item != null && !item.isBlank()) {
                dedup.add(item.trim());
            }
        }
        return List.copyOf(dedup);
    }

    private static List<String> readStringList(ArrayNode arr) {
        List<String> list = new ArrayList<>();
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                String v = CoreJson.getStringAt(arr, i);
                if (v != null && !v.isBlank()) {
                    list.add(v.trim());
                }
            }
        }
        return list;
    }
}
