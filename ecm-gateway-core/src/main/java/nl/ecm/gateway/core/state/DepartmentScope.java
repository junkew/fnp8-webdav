package nl.ecm.gateway.core.state;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavPath;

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

    public JsonObject toJson() {
        JsonArray prefixes = new JsonArray();
        groupPrefixes.forEach(prefixes::add);
        JsonArray admins = new JsonArray();
        delegatedAdminGroups.forEach(admins::add);
        return new JsonObject()
                .put("scopeId", scopeId)
                .put("label", label)
                .put("rootPath", rootPath)
                .put("groupPrefixes", prefixes)
                .put("delegatedAdminGroups", admins)
                .put("description", description)
                .put("groupsOnly", groupsOnly)
                .put("updatedAt", updatedAt.toString());
    }

    public static DepartmentScope fromJson(JsonObject json) {
        String id = json.getString("scopeId", "");
        String label = json.getString("label", id);
        String rootPath = json.getString("rootPath", "/");
        List<String> prefixes = readStringList(json.getJsonArray("groupPrefixes"));
        List<String> admins = readStringList(json.getJsonArray("delegatedAdminGroups"));
        String desc = json.getString("description", "");
        boolean groupsOnly = Boolean.TRUE.equals(json.getBoolean("groupsOnly", Boolean.FALSE));
        Instant updated = Instant.now();
        String rawTs = json.getString("updatedAt");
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

    private static List<String> readStringList(JsonArray arr) {
        List<String> list = new ArrayList<>();
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                String v = arr.getString(i);
                if (v != null && !v.isBlank()) {
                    list.add(v.trim());
                }
            }
        }
        return list;
    }
}
