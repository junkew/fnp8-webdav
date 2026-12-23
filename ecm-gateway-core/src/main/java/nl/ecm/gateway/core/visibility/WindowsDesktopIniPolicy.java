package nl.ecm.gateway.core.visibility;

import java.io.ByteArrayInputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.convention.BuiltInFolderNamingConventionRule;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NodeWritePolicy;

/**
 * Synthesizes a stealth Windows {@code desktop.ini} (UTF-16LE with BOM, {@code HIDDEN | SYSTEM})
 * inside typed or policy-restricted folders so Windows Explorer can render distinct built-in
 * Windows folder icons and Dutch {@code InfoTip} hover tooltips per folder type — with zero
 * software installed on client PCs.
 */
@ApplicationScoped
public class WindowsDesktopIniPolicy implements NodeWritePolicy {

    public static final String DESKTOP_INI_NAME = "desktop.ini";
    public static final DavPropertyName PROP_ICON_RESOURCE =
            new DavPropertyName(FolderWritePolicy.POLICY_NAMESPACE, "iconResource");

    // Stable built-in Windows shell32.dll icons present across Windows 7 / 10 / 11
    public static final String ICON_ARCHIVE_LOCKED = "%SystemRoot%\\System32\\shell32.dll,47";
    public static final String ICON_STRUCTURE = "%SystemRoot%\\System32\\shell32.dll,4";
    public static final String ICON_PDF_ONLY = "%SystemRoot%\\System32\\shell32.dll,70";
    public static final String ICON_OFFICE_DOCS = "%SystemRoot%\\System32\\shell32.dll,126";
    public static final String ICON_CASE_STAR = "%SystemRoot%\\System32\\shell32.dll,43";
    public static final String ICON_CUSTOM_SHIELD = "%SystemRoot%\\System32\\shell32.dll,77";

    @Override
    public boolean isVirtualInfoFile(DavPath path) {
        return path != null && !path.isRoot() && !path.parent().isRoot()
                && DESKTOP_INI_NAME.equalsIgnoreCase(path.name());
    }

    @Override
    public boolean includeInDirectoryListing() {
        return false;
    }

    @Override
    public Optional<DavDocument> synthesizeVirtualInfoFile(GatewayPrincipal principal, DavCollection folder) {
        if (!hasDesktopIni(folder)) {
            return Optional.empty();
        }
        DavPath filePath = folder.path().resolve(DESKTOP_INI_NAME);
        byte[] content = renderDesktopIniBytes(folder);
        String id = "{" + UUID.nameUUIDFromBytes(("virtual-desktop-ini:" + filePath.value()).getBytes(StandardCharsets.UTF_8))
                .toString().toUpperCase() + "}";
        String hash = UUID.nameUUIDFromBytes(content).toString().substring(0, 8);
        Instant modified = folder.lastModifiedAt() != null
                ? folder.lastModifiedAt().truncatedTo(ChronoUnit.SECONDS)
                : Instant.now().truncatedTo(ChronoUnit.SECONDS);

        Map<DavPropertyName, String> props = new LinkedHashMap<>();
        props.put(FolderWritePolicy.PROP_INTERNAL_READONLY, "true");
        props.put(FolderWritePolicy.PROP_INTERNAL_HIDDEN_SYSTEM, "true");
        props.put(FolderWritePolicy.PROP_INTERNAL_VIRTUAL_INFO, "true");

        return Optional.of(new DavDocument(
                filePath,
                id,
                DESKTOP_INI_NAME,
                "text/plain",
                content.length,
                modified,
                modified,
                "\"desktop-ini-" + hash + "-" + content.length + "\"",
                "1.0",
                false,
                props
        ));
    }

    @Override
    public Optional<DavContentStream> openVirtualInfoFile(
            GatewayPrincipal principal,
            DavCollection folder,
            DavPath filePath
    ) {
        if (!isVirtualInfoFile(filePath) || !hasDesktopIni(folder)) {
            return Optional.empty();
        }
        byte[] content = renderDesktopIniBytes(folder);
        String hash = UUID.nameUUIDFromBytes(content).toString().substring(0, 8);
        Instant modified = folder.lastModifiedAt() != null
                ? folder.lastModifiedAt().truncatedTo(ChronoUnit.SECONDS)
                : Instant.now().truncatedTo(ChronoUnit.SECONDS);

        return Optional.of(new DavContentStream(
                new ByteArrayInputStream(content),
                "text/plain",
                content.length,
                "\"desktop-ini-" + hash + "-" + content.length + "\"",
                modified
        ));
    }

    /**
     * Returns {@code true} when this folder carries a folder write restriction, folder type,
     * case number, or explicit custom {@code iconResource} so Windows Explorer should inspect
     * its virtual {@code desktop.ini} (signaled via {@code Z:Win32FileAttributes = 00000011}).
     */
    public static boolean hasDesktopIni(DavNode node) {
        if (node == null || !node.isCollection() || node.path().isRoot()) {
            return false;
        }
        FolderWritePolicy policy = FolderWritePolicy.fromNode(node);
        if (policy.isRestricted()) {
            return true;
        }
        Map<DavPropertyName, String> props = node.customProperties();
        if (props == null || props.isEmpty()) {
            return false;
        }
        return hasNonBlank(props, PROP_ICON_RESOURCE)
                || hasNonBlank(props, BuiltInFolderNamingConventionRule.PROP_FOLDER_TYPE)
                || hasNonBlank(props, BuiltInFolderNamingConventionRule.PROP_ZAAK_NUMMER);
    }

    private static final java.util.regex.Pattern SAFE_ICON_RESOURCE = java.util.regex.Pattern.compile(
            "^%SystemRoot%\\\\System32\\\\(shell32|imageres|ddores)\\.dll,-?[0-9]{1,5}$",
            java.util.regex.Pattern.CASE_INSENSITIVE
    );

    public static String resolveIconResource(DavNode folder) {
        Map<DavPropertyName, String> props = folder.customProperties();
        if (props != null) {
            String explicit = findPropertyValue(props, PROP_ICON_RESOURCE);
            if (explicit != null && !explicit.isBlank() && SAFE_ICON_RESOURCE.matcher(explicit.trim()).matches()) {
                return explicit.trim();
            }
        }
        FolderWritePolicy policy = FolderWritePolicy.fromNode(folder);
        if (!policy.allowFiles() && !policy.allowSubfolders()) {
            return ICON_ARCHIVE_LOCKED;
        }
        if (!policy.allowFiles()) {
            return ICON_STRUCTURE;
        }
        List<String> exts = policy.allowedExtensions();
        if (exts.size() == 1 && ".pdf".equalsIgnoreCase(exts.get(0))) {
            return ICON_PDF_ONLY;
        }
        if (!exts.isEmpty()) {
            return ICON_OFFICE_DOCS;
        }
        if (props != null && hasNonBlank(props, BuiltInFolderNamingConventionRule.PROP_ZAAK_NUMMER)) {
            return ICON_CASE_STAR;
        }
        return ICON_CUSTOM_SHIELD;
    }

    public static String resolveInfoTip(DavNode folder) {
        FolderWritePolicy policy = FolderWritePolicy.fromNode(folder);
        if (!policy.reason().isEmpty()) {
            return singleLine(policy.reason());
        }
        Map<DavPropertyName, String> props = folder.customProperties();
        if (props != null) {
            String zaak = findPropertyValue(props, BuiltInFolderNamingConventionRule.PROP_ZAAK_NUMMER);
            if (zaak != null && !zaak.isBlank()) {
                return singleLine("Zaakmap " + zaak.trim() + " (documenten erven dit zaaknummer automatisch over)");
            }
        }
        if (!policy.allowFiles() && !policy.allowSubfolders()) {
            return "Archiefmap (alleen-lezen): geen nieuwe bestanden of submappen toegestaan.";
        }
        if (!policy.allowFiles()) {
            return "Structuurmap: alleen submappen toegestaan, geen losse bestanden.";
        }
        if (!policy.allowedExtensions().isEmpty()) {
            return "Beperkte map: alleen " + policy.allowedExtensionsCsv() + " toegestaan.";
        }
        return "ECM Gateway map";
    }

    public static String renderDesktopIniText(DavNode folder) {
        String icon = singleLine(resolveIconResource(folder));
        String tip = singleLine(resolveInfoTip(folder));
        return "[.ShellClassInfo]\r\n"
                + "IconResource=" + icon + "\r\n"
                + "InfoTip=" + tip + "\r\n";
    }

    private static String findPropertyValue(Map<DavPropertyName, String> props, DavPropertyName key) {
        String direct = props.get(key);
        if (direct != null && !direct.isBlank()) {
            return direct;
        }
        for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
            if (e.getKey() != null
                    && key.localName().equalsIgnoreCase(e.getKey().localName())
                    && e.getValue() != null
                    && !e.getValue().isBlank()) {
                return e.getValue();
            }
        }
        return null;
    }

    /**
     * Encodes {@code desktop.ini} as UTF-16LE with BOM ({@code FF FE}), which Windows
     * {@code shell32.dll} parses natively with full Dutch diacritics support.
     */
    public static byte[] renderDesktopIniBytes(DavNode folder) {
        byte[] body = renderDesktopIniText(folder).getBytes(StandardCharsets.UTF_16LE);
        ByteBuffer buf = ByteBuffer.allocate(2 + body.length);
        buf.put((byte) 0xFF);
        buf.put((byte) 0xFE);
        buf.put(body);
        return buf.array();
    }

    private static boolean hasNonBlank(Map<DavPropertyName, String> props, DavPropertyName key) {
        String val = props.get(key);
        if (val != null && !val.isBlank()) {
            return true;
        }
        String target = key.localName().toLowerCase(Locale.ROOT);
        for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
            if (e.getKey().localName().toLowerCase(Locale.ROOT).equals(target)
                    && e.getValue() != null && !e.getValue().isBlank()) {
                return true;
            }
        }
        return false;
    }

    private static String singleLine(String text) {
        return text.replaceAll("[\\r\\n]+", " ").trim();
    }
}
