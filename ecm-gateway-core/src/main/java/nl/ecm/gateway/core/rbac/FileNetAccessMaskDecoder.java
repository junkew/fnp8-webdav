package nl.ecm.gateway.core.rbac;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.filenet.api.constants.AccessRight;
import nl.ecm.gateway.core.json.CoreJson;

/**
 * Human-readable decoder for IBM FileNet P8 5.7 {@link AccessRight} bitmasks, standard FileNet
 * preset levels, {@code InheritableDepth}, and {@code PermissionSource}.
 *
 * <p>Used both when inspecting live FileNet CPE ACLs (source of truth) and when explaining the
 * effective FileNet bitmask of Gateway RBAC roles in hover tooltips and comparison matrices.
 */
public final class FileNetAccessMaskDecoder {

    // Official IBM FileNet P8 standard preset masks (expressed without deprecated AccessLevel class)
    public static final int FULL_CONTROL_FOLDER_MASK = 999415;       // 0x000F3FF7
    public static final int WRITE_FOLDER_MASK = 135159;              // 0x00020FF7
    public static final int LINK_FOLDER_MASK = 131121;               // 0x00020031
    public static final int FULL_CONTROL_DOCUMENT_MASK = 998903;     // 0x000F3DF7
    public static final int MAJOR_VERSION_DOCUMENT_MASK = 132599;    // 0x000205F7
    public static final int MINOR_VERSION_DOCUMENT_MASK = 132595;    // 0x000205F3
    public static final int WRITE_DOCUMENT_MASK = 132531;            // 0x000205B3
    public static final int VIEW_CONTENT_MASK = 131201;              // 0x00020081
    public static final int VIEW_PROPERTIES_MASK = 131073;           // 0x00020001

    public record BitDef(
            int bit,
            String code,
            String label,
            String description,
            String category,
            boolean appliesToFolder,
            boolean appliesToDocument,
            boolean keyRight
    ) {
        public String hex() {
            return String.format("0x%08X", bit);
        }

        public ObjectNode toJson() {
            return CoreJson.objectNode()
                    .put("bit", bit)
                    .put("hex", hex())
                    .put("code", code)
                    .put("label", label)
                    .put("description", description)
                    .put("category", category);
        }
    }

    private static final List<BitDef> ALL_BITS = List.of(
            new BitDef(AccessRight.READ_AS_INT, "READ", "Eigenschappen zien",
                    "Mag bestaan en metadata (eigenschappen) lezen.", "view", true, true, true),
            new BitDef(AccessRight.VIEW_CONTENT_AS_INT, "VIEW_CONTENT", "Inhoud bekijken",
                    "Mag de binaire documentinhoud openen en ophalen.", "content", false, true, true),
            new BitDef(AccessRight.WRITE_AS_INT, "WRITE", "Eigenschappen wijzigen",
                    "Mag metadata en annotaties bijwerken.", "edit", true, true, true),
            new BitDef(AccessRight.MINOR_VERSION_AS_INT, "MINOR_VERSION", "Conceptversies (Minor)",
                    "Mag document uitchecken en nieuwe conceptversies opslaan.", "edit", false, true, true),
            new BitDef(AccessRight.MAJOR_VERSION_AS_INT, "MAJOR_VERSION", "Definitieve versies (Major)",
                    "Mag definitieve (major) versies inchecken of promoveren.", "edit", false, true, true),
            new BitDef(AccessRight.PUBLISH_AS_INT, "PUBLISH", "Publiceren",
                    "Mag publicatietemplates en renditions uitvoeren.", "edit", false, true, false),
            new BitDef(AccessRight.CHANGE_STATE_AS_INT, "CHANGE_STATE", "Status / Levenscyclus",
                    "Mag documentlevenscyclus of klasse-status wijzigen.", "edit", false, true, false),
            new BitDef(AccessRight.LINK_AS_INT, "LINK", "In map plaatsen (Filing)",
                    "Mag documenten of submappen in deze map opnemen (filing).", "structure", true, true, true),
            new BitDef(AccessRight.UNLINK_AS_INT, "UNLINK", "Uit map halen (Unfiling)",
                    "Mag documenten of submappen uit deze map loskoppelen.", "structure", true, true, true),
            new BitDef(AccessRight.CREATE_CHILD_AS_INT, "CREATE_CHILD", "Submappen aanmaken",
                    "Mag nieuwe submappen onder deze map aanmaken.", "structure", true, false, true),
            new BitDef(AccessRight.CREATE_INSTANCE_AS_INT, "CREATE_INSTANCE", "Nieuw object aanmaken",
                    "Mag nieuwe objecten van deze klasse aanmaken.", "structure", true, true, false),
            new BitDef(AccessRight.DELETE_AS_INT, "DELETE", "Verwijderen",
                    "Mag de map of het document verwijderen.", "structure", true, true, true),
            new BitDef(AccessRight.READ_ACL_AS_INT, "READ_ACL", "Rechten inzien",
                    "Mag de beveiligingslijst (ACL) bekijken.", "admin", true, true, false),
            new BitDef(AccessRight.WRITE_ACL_AS_INT, "WRITE_ACL", "Rechten beheren (ACL)",
                    "Mag toegangsrechten wijzigen en overerving beheren.", "admin", true, true, true),
            new BitDef(AccessRight.WRITE_OWNER_AS_INT, "WRITE_OWNER", "Eigenaar wijzigen",
                    "Mag eigenaarschap (Owner) van het object aanpassen.", "admin", true, true, false),
            new BitDef(AccessRight.MODIFY_RETENTION_AS_INT, "MODIFY_RETENTION", "Bewaartermijn / Retention",
                    "Mag bewaartermijnen en retentieregels aanpassen.", "admin", true, true, true),
            new BitDef(AccessRight.VIEW_RECOVERABLE_OBJECTS_AS_INT, "VIEW_RECOVERABLE_OBJECTS", "Prullenbak inzien",
                    "Mag soft-deleted / herstelbare objecten zien.", "admin", true, true, false),
            new BitDef(AccessRight.PRIVILEGED_WRITE_AS_INT, "PRIVILEGED_WRITE", "Privileged Write",
                    "Mag systeemvelden (zoals Creator/DateCreated) overschrijven.", "admin", true, true, false)
    );

    private FileNetAccessMaskDecoder() {
    }

    public static ObjectNode decode(int rawMask, boolean forFolder) {
        List<BitDef> granted = new ArrayList<>();
        List<BitDef> missingKey = new ArrayList<>();

        for (BitDef def : ALL_BITS) {
            boolean hasBit = (rawMask & def.bit()) == def.bit();
            if (hasBit) {
                granted.add(def);
            } else if (def.keyRight() && (forFolder ? def.appliesToFolder() : def.appliesToDocument())) {
                missingKey.add(def);
            }
        }

        LevelMatch level = matchStandardLevel(rawMask, forFolder, granted.size());
        ObjectNode bars = computeSummaryBars(rawMask, forFolder);

        ArrayNode grantedArr = CoreJson.arrayNode();
        granted.forEach(b -> grantedArr.add(b.toJson()));
        ArrayNode missingArr = CoreJson.arrayNode();
        missingKey.forEach(b -> missingArr.add(b.toJson()));

        ObjectNode out = CoreJson.objectNode()
                .put("rawMask", rawMask)
                .put("hex", String.format("0x%05X", rawMask))
                .put("hexFull", String.format("0x%08X", rawMask))
                .put("forFolder", forFolder)
                .put("matchedLevelLabel", level.label())
                .put("matchedLevelCode", level.code())
                .put("grantedCount", granted.size());
        out.set("summaryBars", bars);
        out.set("grantedRights", grantedArr);
        out.set("missingKeyRights", missingArr);
        return out;
    }

    public static String describeDepth(int depth) {
        return switch (depth) {
            case 0 -> "Alleen dit object (0)";
            case 1 -> "Dit object + directe inhoud (1)";
            case -1 -> "Dit object + hele onderliggende boom (-1)";
            default -> "Diepte " + depth;
        };
    }

    public static String normalizeSourceCategory(String rawSource) {
        if (rawSource == null || rawSource.isBlank()) {
            return "DIRECT";
        }
        String upper = rawSource.toUpperCase();
        if (upper.contains("DIRECT")) {
            return "DIRECT";
        }
        if (upper.contains("PARENT") || upper.contains("INHERIT")) {
            return "INHERITED";
        }
        if (upper.contains("DEFAULT")) {
            return "DEFAULT";
        }
        if (upper.contains("TEMPLATE") || upper.contains("PROXY")) {
            return "TEMPLATE";
        }
        if (upper.contains("MARKING")) {
            return "MARKING";
        }
        return upper;
    }

    public static String describeSource(String rawSource) {
        return switch (normalizeSourceCategory(rawSource)) {
            case "DIRECT" -> "● Direct op deze map";
            case "INHERITED" -> "↓ Geërfd van bovenliggende map";
            case "DEFAULT" -> "⚙️ Standaard op objectklasse";
            case "TEMPLATE" -> "📋 Security Policy / Template";
            case "MARKING" -> "🏷️ Marking Set";
            default -> rawSource == null ? "Onbekend" : rawSource;
        };
    }

    private record LevelMatch(String code, String label) {
    }

    private static LevelMatch matchStandardLevel(int mask, boolean forFolder, int grantedCount) {
        if (mask == 0) {
            return new LevelMatch("NONE", "Geen FileNet-rechten");
        }
        int adminOnlyBits = AccessRight.WRITE_ACL_AS_INT
                | AccessRight.WRITE_OWNER_AS_INT
                | AccessRight.PRIVILEGED_WRITE_AS_INT
                | AccessRight.MODIFY_RETENTION_AS_INT;
        int destructiveOrAdminBits = adminOnlyBits | AccessRight.DELETE_AS_INT;
        if (forFolder) {
            if (mask == FULL_CONTROL_FOLDER_MASK
                    || hasAll(mask, AccessRight.READ_AS_INT | AccessRight.WRITE_AS_INT
                    | AccessRight.DELETE_AS_INT | AccessRight.WRITE_ACL_AS_INT)) {
                return new LevelMatch("FULL_CONTROL_FOLDER", "Volledig beheer (Folder)");
            }
            if (!hasAny(mask, adminOnlyBits)) {
                if (mask == WRITE_FOLDER_MASK
                        || hasAll(mask, AccessRight.READ_AS_INT | AccessRight.WRITE_AS_INT
                        | AccessRight.CREATE_CHILD_AS_INT | AccessRight.LINK_AS_INT)) {
                    return new LevelMatch("WRITE_FOLDER", "Map bewerken & submappen");
                }
            }
            if (!hasAny(mask, destructiveOrAdminBits)) {
                int folderWriteBits = AccessRight.WRITE_AS_INT | AccessRight.CREATE_CHILD_AS_INT | AccessRight.UNLINK_AS_INT;
                if (mask == LINK_FOLDER_MASK
                        || (hasAll(mask, AccessRight.READ_AS_INT | AccessRight.LINK_AS_INT) && !hasAny(mask, folderWriteBits))) {
                    return new LevelMatch("LINK_FOLDER", "In map plaatsen (Filing)");
                }
                if (mask == VIEW_PROPERTIES_MASK || mask == AccessRight.READ_AS_INT) {
                    return new LevelMatch("VIEW_PROPERTIES", "Alleen eigenschappen zien");
                }
            }
        } else {
            if (mask == FULL_CONTROL_DOCUMENT_MASK
                    || hasAll(mask, AccessRight.READ_AS_INT | AccessRight.VIEW_CONTENT_AS_INT
                    | AccessRight.WRITE_AS_INT | AccessRight.DELETE_AS_INT | AccessRight.WRITE_ACL_AS_INT)) {
                return new LevelMatch("FULL_CONTROL_DOCUMENT", "Volledig beheer (Document)");
            }
            if (!hasAny(mask, adminOnlyBits)) {
                if (mask == MAJOR_VERSION_DOCUMENT_MASK
                        || hasAll(mask, AccessRight.VIEW_CONTENT_AS_INT | AccessRight.WRITE_AS_INT
                        | AccessRight.MAJOR_VERSION_AS_INT)) {
                    return new LevelMatch("MAJOR_VERSION_DOCUMENT", "Bewerken + Definitieve versies");
                }
                if (mask == MINOR_VERSION_DOCUMENT_MASK
                        || (hasAll(mask, AccessRight.VIEW_CONTENT_AS_INT | AccessRight.WRITE_AS_INT
                        | AccessRight.MINOR_VERSION_AS_INT) && !hasAny(mask, AccessRight.MAJOR_VERSION_AS_INT))) {
                    return new LevelMatch("MINOR_VERSION_DOCUMENT", "Bewerken + Conceptversies");
                }
                int versionBits = AccessRight.MAJOR_VERSION_AS_INT | AccessRight.MINOR_VERSION_AS_INT;
                if (mask == WRITE_DOCUMENT_MASK
                        || (hasAll(mask, AccessRight.VIEW_CONTENT_AS_INT | AccessRight.WRITE_AS_INT) && !hasAny(mask, versionBits))) {
                    return new LevelMatch("WRITE_DOCUMENT", "Eigenschappen bewerken");
                }
            }
            if (!hasAny(mask, destructiveOrAdminBits)) {
                int mutationBits = AccessRight.WRITE_AS_INT | AccessRight.MAJOR_VERSION_AS_INT
                        | AccessRight.MINOR_VERSION_AS_INT | AccessRight.LINK_AS_INT
                        | AccessRight.UNLINK_AS_INT | AccessRight.CHANGE_STATE_AS_INT | AccessRight.PUBLISH_AS_INT;
                if (mask == VIEW_CONTENT_MASK
                        || (hasAll(mask, AccessRight.READ_AS_INT | AccessRight.VIEW_CONTENT_AS_INT) && !hasAny(mask, mutationBits))) {
                    return new LevelMatch("VIEW_CONTENT", "Inhoud bekijken (Lezer)");
                }
                if (mask == VIEW_PROPERTIES_MASK || mask == AccessRight.READ_AS_INT) {
                    return new LevelMatch("VIEW_PROPERTIES", "Alleen zien (Geen inhoud)");
                }
            }
        }
        return new LevelMatch("CUSTOM", "Maatwerk (" + grantedCount + " rechten)");
    }

    private static ObjectNode computeSummaryBars(int mask, boolean forFolder) {
        String view = hasAny(mask, AccessRight.READ_AS_INT) ? "full" : "none";
        String content = hasAny(mask, AccessRight.VIEW_CONTENT_AS_INT)
                ? "full"
                : (forFolder ? "na" : "none");

        int editFull = forFolder
                ? AccessRight.WRITE_AS_INT
                : (AccessRight.WRITE_AS_INT | AccessRight.MINOR_VERSION_AS_INT | AccessRight.MAJOR_VERSION_AS_INT);
        int editAny = AccessRight.WRITE_AS_INT | AccessRight.MINOR_VERSION_AS_INT
                | AccessRight.MAJOR_VERSION_AS_INT | AccessRight.PUBLISH_AS_INT | AccessRight.CHANGE_STATE_AS_INT;
        String edit = hasAll(mask, editFull) ? "full" : (hasAny(mask, editAny) ? "partial" : "none");

        int structFull = forFolder
                ? (AccessRight.LINK_AS_INT | AccessRight.UNLINK_AS_INT | AccessRight.CREATE_CHILD_AS_INT | AccessRight.DELETE_AS_INT)
                : (AccessRight.LINK_AS_INT | AccessRight.UNLINK_AS_INT | AccessRight.DELETE_AS_INT);
        int structAny = AccessRight.LINK_AS_INT | AccessRight.UNLINK_AS_INT
                | AccessRight.CREATE_CHILD_AS_INT | AccessRight.CREATE_INSTANCE_AS_INT | AccessRight.DELETE_AS_INT;
        String structure = hasAll(mask, structFull) ? "full" : (hasAny(mask, structAny) ? "partial" : "none");

        int adminFull = AccessRight.READ_ACL_AS_INT | AccessRight.WRITE_ACL_AS_INT;
        int adminAny = AccessRight.READ_ACL_AS_INT | AccessRight.WRITE_ACL_AS_INT
                | AccessRight.WRITE_OWNER_AS_INT | AccessRight.MODIFY_RETENTION_AS_INT;
        String admin = hasAll(mask, adminFull) ? "full" : (hasAny(mask, adminAny) ? "partial" : "none");

        return CoreJson.objectNode()
                .put("view", view)
                .put("content", content)
                .put("edit", edit)
                .put("structure", structure)
                .put("admin", admin);
    }

    private static boolean hasAll(int mask, int bits) {
        return bits != 0 && (mask & bits) == bits;
    }

    private static boolean hasAny(int mask, int bits) {
        return (mask & bits) != 0;
    }

    /**
     * Returns all known FileNet P8 {@link AccessRight} bit definitions for interactive bitmask
     * editors in the Admin Portal.
     */
    public static ArrayNode allBitsJson() {
        ArrayNode arr = CoreJson.arrayNode();
        for (BitDef def : ALL_BITS) {
            arr.add(def.toJson()
                    .put("appliesToFolder", def.appliesToFolder())
                    .put("appliesToDocument", def.appliesToDocument())
                    .put("keyRight", def.keyRight()));
        }
        return arr;
    }

    /**
     * Identifies FileNet built-in / central system principals (e.g. {@code #CREATOR-OWNER},
     * {@code #AUTHENTICATED-USERS}, {@code #REALM-USERS}, {@code p8admins}) that delegated
     * department administrators must not mutate.
     */
    public static boolean isSystemPrincipal(String granteeName) {
        if (granteeName == null || granteeName.isBlank()) {
            return false;
        }
        String norm = granteeName.trim().toLowerCase(Locale.ROOT);
        if (norm.startsWith("#")) {
            return true;
        }
        return norm.equals("p8admins") || norm.equals("p8admin") || norm.equals("ecm-admins")
                || norm.startsWith("p8admins@") || norm.startsWith("p8admin@")
                || norm.startsWith("cn=p8admins,") || norm.startsWith("cn=p8admin,");
    }

    /**
     * Matches a live FileNet CPE {@code AccessMask} against configured role presets (bitmask
     * templates). Checks combined folder+document mask (when {@code depth != 0}), folder-only mask,
     * and document-only mask.
     */
    public static ObjectNode matchRolePreset(int rawMask, boolean forFolder, int depth, List<RoleDefinition> roleCatalog) {
        if (rawMask == 0 || roleCatalog == null || roleCatalog.isEmpty()) {
            return null;
        }
        for (RoleDefinition role : roleCatalog) {
            int folderMask = role.toFileNetAccessMask(true);
            int docMask = role.toFileNetAccessMask(false);
            int combinedMask = folderMask | docMask;
            if ((forFolder && depth != 0 && rawMask == combinedMask && combinedMask != 0)
                    || (forFolder && rawMask == folderMask && folderMask != 0)
                    || (!forFolder && rawMask == docMask && docMask != 0)
                    || (rawMask == combinedMask && combinedMask != 0)) {
                return CoreJson.objectNode()
                        .put("roleId", role.roleId())
                        .put("label", role.label())
                        .put("color", role.color())
                        .put("symbol", role.symbol());
            }
        }
        return null;
    }

    /**
     * Evaluates a user's real effective FileNet P8 bitmask against a live {@code AccessPermission}
     * array following exact CPE precedence rules: union of matching {@code ALLOW} masks minus union
     * of matching {@code DENY} masks ({@code DENY} always wins).
     */
    public static ObjectNode evaluateEffectiveMask(
            ArrayNode permissions,
            boolean forFolder,
            String userId,
            Set<String> userGroups,
            String owner,
            String creator
    ) {
        String normUser = normalizePrincipal(userId);
        Set<String> normGroups = new LinkedHashSet<>();
        if (userGroups != null) {
            for (String g : userGroups) {
                String ng = normalizePrincipal(g);
                if (!ng.isEmpty()) {
                    normGroups.add(ng);
                }
            }
        }
        boolean isOwnerOrCreator = !normUser.isEmpty()
                && (matchesPrincipal(normUser, owner) || matchesPrincipal(normUser, creator));

        int allowMask = 0;
        int denyMask = 0;
        ArrayNode contributions = CoreJson.arrayNode();

        if (permissions != null) {
            for (int i = 0; i < permissions.size(); i++) {
                ObjectNode perm = CoreJson.getObjectAt(permissions, i);
                if (perm == null) {
                    continue;
                }
                String grantee = CoreJson.getString(perm, "granteeName", "");
                String matchedReason = matchGranteeReason(grantee, normUser, normGroups, isOwnerOrCreator);
                if (matchedReason == null) {
                    continue;
                }
                int mask = CoreJson.getInt(perm, "accessMask", 0);
                String accessType = CoreJson.getString(perm, "accessType", "ALLOW");
                boolean isDeny = accessType.toUpperCase(Locale.ROOT).contains("DENY");
                if (isDeny) {
                    denyMask |= mask;
                } else {
                    allowMask |= mask;
                }
                ObjectNode contrib = CoreJson.objectNode()
                        .put("granteeName", grantee)
                        .put("accessType", isDeny ? "DENY" : "ALLOW")
                        .put("accessMask", mask)
                        .put("sourceCategory", CoreJson.getString(perm, "sourceCategory", "DIRECT"))
                        .put("sourceLabel", CoreJson.getString(perm, "sourceLabel", ""))
                        .put("inheritableDepth", CoreJson.getInt(perm, "inheritableDepth", 0))
                        .put("depthLabel", CoreJson.getString(perm, "depthLabel", ""))
                        .put("matchedBecause", matchedReason);
                contrib.set("decodedMask", decode(mask, forFolder));
                contributions.add(contrib);
            }
        }

        int effectiveMask = allowMask & ~denyMask;
        ObjectNode out = CoreJson.objectNode()
                .put("allowMask", allowMask)
                .put("denyMask", denyMask)
                .put("effectiveMask", effectiveMask)
                .put("hasWriteAcl", (effectiveMask & AccessRight.WRITE_ACL_AS_INT) == AccessRight.WRITE_ACL_AS_INT);
        out.set("decodedEffectiveMask", decode(effectiveMask, forFolder));
        if (denyMask != 0) {
            out.set("decodedDenyMask", decode(denyMask, forFolder));
        } else {
            out.putNull("decodedDenyMask");
        }
        out.set("contributions", contributions);
        return out;
    }

    private static String matchGranteeReason(
            String grantee,
            String normUser,
            Set<String> normGroups,
            boolean isOwnerOrCreator
    ) {
        if (grantee == null || grantee.isBlank()) {
            return null;
        }
        String raw = grantee.trim();
        String upper = raw.toUpperCase(Locale.ROOT);
        if (upper.equals("#AUTHENTICATED-USERS")) {
            return "Speciale FileNet-groep (#AUTHENTICATED-USERS)";
        }
        if (upper.startsWith("#REALM-USERS")) {
            return "Speciale FileNet-groep (" + raw + ")";
        }
        if (upper.equals("#CREATOR-OWNER")) {
            return isOwnerOrCreator ? "Eigenaar / Maker (#CREATOR-OWNER)" : null;
        }
        String normGrantee = normalizePrincipal(raw);
        if (!normUser.isEmpty() && normGrantee.equals(normUser)) {
            return "Directe gebruiker (" + raw + ")";
        }
        if (normGroups.contains(normGrantee)) {
            return "AD/ISVD-groepslidmaatschap (" + raw + ")";
        }
        return null;
    }

    private static boolean matchesPrincipal(String normUser, String principalValue) {
        if (principalValue == null || principalValue.isBlank()) {
            return false;
        }
        return normalizePrincipal(principalValue).equals(normUser);
    }

    public static String normalizePrincipal(String raw) {
        if (raw == null || raw.isBlank()) {
            return "";
        }
        String s = raw.trim();
        // Extract CN=... if distinguished name is supplied
        if (s.toLowerCase(Locale.ROOT).startsWith("cn=")) {
            int comma = s.indexOf(',');
            s = comma > 3 ? s.substring(3, comma) : s.substring(3);
        }
        int at = s.indexOf('@');
        if (at > 0) {
            s = s.substring(0, at);
        }
        return s.trim().toLowerCase(Locale.ROOT);
    }
}
