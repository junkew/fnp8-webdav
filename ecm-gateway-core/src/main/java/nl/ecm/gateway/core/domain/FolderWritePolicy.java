package nl.ecm.gateway.core.domain;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Immutable folder-level write policy parsed from a {@link DavCollection}'s custom properties
 * (originating from {@code .ecm-folder.json}, FileNet folder properties, WebDAV {@code PROPPATCH},
 * or the {@code /wopi/ui} management panel).
 */
public record FolderWritePolicy(
        boolean allowFiles,
        boolean allowSubfolders,
        List<String> allowedExtensions,
        String reason,
        boolean blockDownload,
        int maxFileSizeMb
) {

    public static final String POLICY_NAMESPACE = "urn:ecm:folder:policy";
    public static final String INTERNAL_NAMESPACE = "urn:ecm:internal";
    public static final DavPropertyName PROP_ALLOW_FILES = new DavPropertyName(POLICY_NAMESPACE, "allowFiles");
    public static final DavPropertyName PROP_ALLOW_SUBFOLDERS = new DavPropertyName(POLICY_NAMESPACE, "allowSubfolders");
    public static final DavPropertyName PROP_ALLOWED_EXTENSIONS = new DavPropertyName(POLICY_NAMESPACE, "allowedExtensions");
    public static final DavPropertyName PROP_REASON = new DavPropertyName(POLICY_NAMESPACE, "reason");
    public static final DavPropertyName PROP_BLOCK_DOWNLOAD = new DavPropertyName(POLICY_NAMESPACE, "blockDownload");
    public static final DavPropertyName PROP_MAX_FILE_SIZE_MB = new DavPropertyName(POLICY_NAMESPACE, "maxFileSizeMb");
    public static final DavPropertyName PROP_INTERNAL_READONLY = new DavPropertyName(INTERNAL_NAMESPACE, "readonly");
    public static final DavPropertyName PROP_INTERNAL_HIDDEN_SYSTEM = new DavPropertyName(INTERNAL_NAMESPACE, "hiddenSystem");
    public static final DavPropertyName PROP_INTERNAL_VIRTUAL_INFO = new DavPropertyName(INTERNAL_NAMESPACE, "virtualInfoFile");

    public static final FolderWritePolicy UNRESTRICTED = new FolderWritePolicy(true, true, List.of(), "", false, 0);

    public FolderWritePolicy(
            boolean allowFiles,
            boolean allowSubfolders,
            List<String> allowedExtensions,
            String reason
    ) {
        this(allowFiles, allowSubfolders, allowedExtensions, reason, false, 0);
    }

    public FolderWritePolicy {
        allowedExtensions = normalizeExtensions(allowedExtensions);
        reason = reason == null ? "" : reason.trim();
        maxFileSizeMb = Math.max(0, maxFileSizeMb);
    }

    public static FolderWritePolicy fromNode(DavNode node) {
        if (node == null || node.customProperties() == null || node.customProperties().isEmpty()) {
            return UNRESTRICTED;
        }
        return fromProperties(node.customProperties());
    }

    public static FolderWritePolicy fromProperties(Map<DavPropertyName, String> props) {
        if (props == null || props.isEmpty()) {
            return UNRESTRICTED;
        }
        boolean allowFiles = parseBoolean(findProperty(props, "allowFiles", "allowDocuments"), true);
        boolean allowSubfolders = parseBoolean(findProperty(props, "allowSubfolders"), true);
        String extRaw = findProperty(props, "allowedExtensions");
        List<String> extensions = parseExtensions(extRaw);
        String reason = findProperty(props, "reason", "policyReason");
        boolean blockDownload = parseBoolean(findProperty(props, "blockDownload"), false);
        int maxFileSizeMb = parseInt(findProperty(props, "maxFileSizeMb"), 0);
        if (allowFiles && allowSubfolders && extensions.isEmpty()
                && (reason == null || reason.isBlank()) && !blockDownload && maxFileSizeMb <= 0) {
            return UNRESTRICTED;
        }
        return new FolderWritePolicy(allowFiles, allowSubfolders, extensions, reason, blockDownload, maxFileSizeMb);
    }

    public boolean isRestricted() {
        return !allowFiles || !allowSubfolders || !allowedExtensions.isEmpty() || blockDownload || maxFileSizeMb > 0;
    }

    public long maxFileSizeBytes() {
        return maxFileSizeMb <= 0 ? 0L : maxFileSizeMb * 1024L * 1024L;
    }

    public boolean isExtensionAllowed(String fileName) {
        if (allowedExtensions.isEmpty()) {
            return true;
        }
        String ext = extractExtension(fileName);
        if (ext.isEmpty()) {
            return false;
        }
        return allowedExtensions.contains(ext);
    }

    public String effectiveFileDenyReason(DavPath folderPath, String fileName) {
        String base;
        if (!allowFiles) {
            base = "Bestanden aanmaken is niet toegestaan in map '" + folderPath.value() + "'.";
        } else {
            String ext = extractExtension(fileName);
            String extLabel = ext.isEmpty() ? "(zonder extensie)" : "'" + ext + "'";
            base = "Bestandstype " + extLabel + " is niet toegestaan in map '" + folderPath.value()
                    + "'. Alleen toegestaan: " + String.join(", ", allowedExtensions) + ".";
        }
        return reason.isEmpty() ? base : reason + " (" + base + ")";
    }

    public String effectiveSubfolderDenyReason(DavPath folderPath) {
        String base = "Submappen aanmaken is niet toegestaan in map '" + folderPath.value() + "'.";
        return reason.isEmpty() ? base : reason + " (" + base + ")";
    }

    public String allowedExtensionsCsv() {
        return String.join(", ", allowedExtensions);
    }

    public String renderReadmeText(DavPath folderPath) {
        String sampleExt = allowedExtensions.isEmpty() ? ".docx" : allowedExtensions.get(0);
        StringBuilder sb = new StringBuilder();
        sb.append("================================================================\r\n");
        sb.append("MAPREGELS & CONVENTIES (ECM Gateway) — ").append(folderPath.value()).append("\r\n");
        sb.append("================================================================\r\n\r\n");
        sb.append("Bestanden aanmaken : ");
        if (!allowFiles) {
            sb.append("NIET TOEGESTAAN\r\n");
        } else if (!allowedExtensions.isEmpty()) {
            sb.append("ALLEEN EXTENSIES ").append(String.join(", ", allowedExtensions)).append("\r\n");
        } else {
            sb.append("TOEGESTAAN\r\n");
        }
        sb.append("Submappen aanmaken : ").append(allowSubfolders ? "TOEGESTAAN" : "NIET TOEGESTAAN").append("\r\n");
        if (!reason.isEmpty()) {
            sb.append("\r\nReden:\r\n  ").append(reason).append("\r\n");
        }

        sb.append("\r\n----------------------------------------------------------------\r\n");
        sb.append("WINDOWS NAAMREGELS (mappen en bestanden)\r\n");
        sb.append("  Verboden tekens: \\ / : * ? \" < > |  (geen ':' gebruiken!)\r\n");
        sb.append("  Gebruik '@' of '[...]' als prefix en druk daarna 1x op F5.\r\n");

        sb.append("\r\nMAP-CONVENTIES IN DEZE MAP (folders):\r\n");
        if (allowSubfolders) {
            sb.append("  @structuur <naam>       bv. @structuur Onderverdeling -> 'Onderverdeling'\r\n");
            sb.append("  @pdf <naam>             bv. @pdf Facturen             -> 'Facturen' (alleen .pdf)\r\n");
            sb.append("  @office <naam>          bv. @office Werkdocumenten    -> 'Werkdocumenten'\r\n");
            sb.append("  @archief <naam>         bv. @archief 2025             -> '2025' (alleen-lezen)\r\n");
            sb.append("  @zaak=<nr> <naam>       bv. @zaak=Z-2026-0042 Janssen   -> 'Janssen' (ZaakNummer)\r\n");
            sb.append("  @dossier=<nr> <naam>    bv. @dossier=Z-2026-0050 Bakker -> 'Bakker' + 3 submappen\r\n");
        } else {
            sb.append("  (Niet van toepassing: nieuwe submappen zijn in deze map geblokkeerd.)\r\n");
        }

        sb.append("\r\nBESTAND-CONVENTIES IN DEZE MAP (bestanden):\r\n");
        if (allowFiles) {
            sb.append("  @vertrouwelijk <naam>   bv. @vertrouwelijk Contract").append(sampleExt)
                    .append(" -> 'Contract").append(sampleExt).append("' (Vertrouwelijk)\r\n");
            sb.append("  @intern <naam>          bv. @intern Notitie").append(sampleExt)
                    .append("         -> 'Notitie").append(sampleExt).append("' (Intern)\r\n");
            sb.append("  @definitief <naam>      bv. @definitief Rapport").append(sampleExt)
                    .append("     -> 'Rapport").append(sampleExt).append("' (Definitief)\r\n");
            sb.append("  @concept <naam>         bv. @concept Voorstel").append(sampleExt)
                    .append("       -> 'Voorstel").append(sampleExt).append("' (Concept)\r\n");
            sb.append("  @type=<soort> <naam>    bv. @type=Factuur 2026").append(sampleExt)
                    .append("      -> '2026").append(sampleExt).append("' (DocumentType)\r\n");
            sb.append("  @zaak=<nr> <naam>       bv. @zaak=Z-2026-0099 Doc").append(sampleExt)
                    .append("   -> 'Doc").append(sampleExt).append("' (ZaakNummer)\r\n");
        } else {
            sb.append("  (Niet van toepassing: nieuwe bestanden zijn in deze map geblokkeerd.)\r\n");
        }

        sb.append("\r\n----------------------------------------------------------------\r\n");
        sb.append("Let op: Windows Verkenner toont bij een geblokkeerde actie altijd\r\n");
        sb.append("een algemene 'Toegang geweigerd'-melding. Dit bestand toont de\r\n");
        sb.append("actuele regels en conventies voor deze map.\r\n");
        sb.append("Dit bestand is automatisch gegenereerd en alleen-lezen.\r\n");
        return sb.toString();
    }

    public List<DavPropertyUpdate> toPropertyUpdates() {
        List<DavPropertyUpdate> updates = new ArrayList<>();
        updates.add(allowFiles
                ? DavPropertyUpdate.remove(PROP_ALLOW_FILES)
                : DavPropertyUpdate.set(PROP_ALLOW_FILES, "false"));
        updates.add(allowSubfolders
                ? DavPropertyUpdate.remove(PROP_ALLOW_SUBFOLDERS)
                : DavPropertyUpdate.set(PROP_ALLOW_SUBFOLDERS, "false"));
        updates.add(allowedExtensions.isEmpty()
                ? DavPropertyUpdate.remove(PROP_ALLOWED_EXTENSIONS)
                : DavPropertyUpdate.set(PROP_ALLOWED_EXTENSIONS, String.join(",", allowedExtensions)));
        updates.add(reason.isEmpty()
                ? DavPropertyUpdate.remove(PROP_REASON)
                : DavPropertyUpdate.set(PROP_REASON, reason));
        updates.add(blockDownload
                ? DavPropertyUpdate.set(PROP_BLOCK_DOWNLOAD, "true")
                : DavPropertyUpdate.remove(PROP_BLOCK_DOWNLOAD));
        updates.add(maxFileSizeMb > 0
                ? DavPropertyUpdate.set(PROP_MAX_FILE_SIZE_MB, String.valueOf(maxFileSizeMb))
                : DavPropertyUpdate.remove(PROP_MAX_FILE_SIZE_MB));
        return updates;
    }

    public static List<String> parseExtensions(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        String[] parts = raw.split("[,;\\s]+");
        return normalizeExtensions(List.of(parts));
    }

    private static List<String> normalizeExtensions(List<String> input) {
        if (input == null || input.isEmpty()) {
            return List.of();
        }
        Set<String> normalized = new LinkedHashSet<>();
        for (String item : input) {
            if (item == null) {
                continue;
            }
            String trimmed = item.trim().toLowerCase(Locale.ROOT);
            if (trimmed.isEmpty() || ".".equals(trimmed) || "*".equals(trimmed) || ".*".equals(trimmed)) {
                continue;
            }
            if (!trimmed.startsWith(".")) {
                trimmed = "." + trimmed;
            }
            normalized.add(trimmed);
        }
        return List.copyOf(normalized);
    }

    private static String extractExtension(String fileName) {
        if (fileName == null || fileName.isBlank()) {
            return "";
        }
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dot).toLowerCase(Locale.ROOT);
    }

    private static String findProperty(Map<DavPropertyName, String> props, String... localNames) {
        // Prefer canonical urn:ecm:folder:policy namespace first
        for (String target : localNames) {
            for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
                if (POLICY_NAMESPACE.equals(e.getKey().namespaceUri())
                        && e.getKey().localName().equalsIgnoreCase(target)) {
                    return e.getValue();
                }
            }
        }
        // Fallback to any backend namespace (e.g. urn:filenet:p8:props)
        for (String target : localNames) {
            for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
                if (e.getKey().localName().equalsIgnoreCase(target)) {
                    return e.getValue();
                }
            }
        }
        return null;
    }

    private static boolean parseBoolean(String value, boolean defaultValue) {
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        String trimmed = value.trim().toLowerCase(Locale.ROOT);
        if ("false".equals(trimmed) || "0".equals(trimmed) || "no".equals(trimmed) || "nee".equals(trimmed)) {
            return false;
        }
        if ("true".equals(trimmed) || "1".equals(trimmed) || "yes".equals(trimmed) || "ja".equals(trimmed)) {
            return true;
        }
        return defaultValue;
    }

    private static int parseInt(String value, int defaultValue) {
        if (value == null || value.isBlank()) {
            return defaultValue;
        }
        try {
            return Math.max(0, Integer.parseInt(value.trim()));
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }
}
