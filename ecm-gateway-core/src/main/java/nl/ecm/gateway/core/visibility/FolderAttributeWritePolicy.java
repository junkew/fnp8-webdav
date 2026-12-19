package nl.ecm.gateway.core.visibility;

import java.io.ByteArrayInputStream;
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
 * Enforces {@link FolderWritePolicy} rules attached to folders (via {@code .ecm-folder.json},
 * FileNet custom folder properties, WebDAV {@code PROPPATCH}, or {@code /wopi/ui}) and synthesizes
 * a self-describing read-only {@code _INFO_*.txt} file inside restricted or case-tagged folders.
 *
 * <p>Because Windows Explorer displays the first filename inside a WebDAV folder directly in its
 * hover tooltip ({@code Bestanden: _INFO_Alleen_lezen_archief.txt}), the filename itself acts as
 * an instant, zero-install hover tooltip for end users.
 */
@ApplicationScoped
public class FolderAttributeWritePolicy implements NodeWritePolicy {

    public static final String INFO_PREFIX = "_INFO_";
    public static final String INFO_SUFFIX = ".txt";
    public static final String FILE_ARCHIVE_READONLY = "_INFO_Alleen_lezen_archief.txt";
    public static final String FILE_STRUCTURE_ONLY = "_INFO_Alleen_submappen_geen_bestanden.txt";
    public static final String FILE_PDF_ONLY = "_INFO_Alleen_PDF_toegestaan.txt";
    public static final String FILE_OFFICE_ONLY = "_INFO_Alleen_Office_en_PDF.txt";
    public static final String FILE_NO_SUBFOLDERS = "_INFO_Geen_submappen_toegestaan.txt";
    public static final String FILE_GENERIC_RESTRICTED = "_INFO_Mapregels_beperkt.txt";
    public static final String PRECONDITION_TAG = "folder-write-restricted";

    @Override
    public WriteDecision checkCreateFile(
            GatewayPrincipal principal,
            DavCollection parentFolder,
            DavPath targetFile,
            String contentType
    ) {
        if (isVirtualInfoFile(targetFile)) {
            return WriteDecision.deny(
                    "'" + targetFile.name() + "' is een automatisch gegenereerd alleen-lezen uitlegbestand.",
                    PRECONDITION_TAG
            );
        }
        FolderWritePolicy policy = FolderWritePolicy.fromNode(parentFolder);
        if (!policy.allowFiles() || !policy.isExtensionAllowed(targetFile.name())) {
            return WriteDecision.deny(
                    policy.effectiveFileDenyReason(parentFolder.path(), targetFile.name()),
                    PRECONDITION_TAG
            );
        }
        return WriteDecision.allow();
    }

    @Override
    public WriteDecision checkCreateFolder(
            GatewayPrincipal principal,
            DavCollection parentFolder,
            DavPath targetFolder
    ) {
        FolderWritePolicy policy = FolderWritePolicy.fromNode(parentFolder);
        if (!policy.allowSubfolders()) {
            return WriteDecision.deny(
                    policy.effectiveSubfolderDenyReason(parentFolder.path()),
                    PRECONDITION_TAG
            );
        }
        return WriteDecision.allow();
    }

    @Override
    public boolean isVirtualInfoFile(DavPath path) {
        if (path == null || path.isRoot()) {
            return false;
        }
        String name = path.name();
        return (name.startsWith(INFO_PREFIX) && name.endsWith(INFO_SUFFIX))
                || "_LEESMIJ_MAPREGELS.txt".equalsIgnoreCase(name);
    }

    @Override
    public Optional<DavDocument> synthesizeVirtualInfoFile(GatewayPrincipal principal, DavCollection folder) {
        Optional<String> infoFileName = resolveInfoFileName(folder);
        if (infoFileName.isEmpty()) {
            return Optional.empty();
        }
        String fileName = infoFileName.get();
        DavPath filePath = folder.path().resolve(fileName);
        byte[] content = renderFolderInfoText(folder).getBytes(StandardCharsets.UTF_8);
        String id = "{" + UUID.nameUUIDFromBytes(("virtual-info:" + filePath.value()).getBytes(StandardCharsets.UTF_8))
                .toString().toUpperCase() + "}";
        String contentHash = UUID.nameUUIDFromBytes(content).toString().substring(0, 8);
        Instant modified = folder.lastModifiedAt() != null
                ? folder.lastModifiedAt().truncatedTo(ChronoUnit.SECONDS)
                : Instant.now().truncatedTo(ChronoUnit.SECONDS);
        Map<DavPropertyName, String> props = new LinkedHashMap<>();
        props.put(FolderWritePolicy.PROP_INTERNAL_READONLY, "true");
        props.put(FolderWritePolicy.PROP_INTERNAL_VIRTUAL_INFO, "true");

        return Optional.of(new DavDocument(
                filePath,
                id,
                fileName,
                "text/plain; charset=utf-8",
                content.length,
                modified,
                modified,
                "\"virtual-info-" + contentHash + "-" + content.length + "\"",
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
        Optional<String> expectedName = resolveInfoFileName(folder);
        if (expectedName.isEmpty() || !expectedName.get().equalsIgnoreCase(filePath.name())) {
            return Optional.empty();
        }
        byte[] content = renderFolderInfoText(folder).getBytes(StandardCharsets.UTF_8);
        String contentHash = UUID.nameUUIDFromBytes(content).toString().substring(0, 8);
        Instant modified = folder.lastModifiedAt() != null
                ? folder.lastModifiedAt().truncatedTo(ChronoUnit.SECONDS)
                : Instant.now().truncatedTo(ChronoUnit.SECONDS);

        return Optional.of(new DavContentStream(
                new ByteArrayInputStream(content),
                "text/plain; charset=utf-8",
                content.length,
                "\"virtual-info-" + contentHash + "-" + content.length + "\"",
                modified
        ));
    }

    /**
     * Computes a self-describing, Windows-safe {@code _INFO_*.txt} filename so Windows Explorer's
     * hover tooltip ({@code Bestanden: ...}) immediately communicates the active folder rule or case number.
     */
    public static Optional<String> resolveInfoFileName(DavNode folder) {
        if (folder == null || !folder.isCollection() || folder.path().isRoot()) {
            return Optional.empty();
        }
        FolderWritePolicy policy = FolderWritePolicy.fromNode(folder);
        String zaakNummer = extractZaakNummer(folder);

        if (policy.isRestricted()) {
            if (!policy.allowFiles() && !policy.allowSubfolders()) {
                return Optional.of(FILE_ARCHIVE_READONLY);
            }
            if (!policy.allowFiles()) {
                return Optional.of(FILE_STRUCTURE_ONLY);
            }
            List<String> exts = policy.allowedExtensions();
            if (exts.size() == 1 && ".pdf".equalsIgnoreCase(exts.get(0))) {
                return Optional.of(FILE_PDF_ONLY);
            }
            if (exts.size() == 4 && exts.containsAll(List.of(".docx", ".xlsx", ".pptx", ".pdf"))) {
                return Optional.of(FILE_OFFICE_ONLY);
            }
            if (!exts.isEmpty()) {
                String joined = exts.stream()
                        .limit(3)
                        .map(e -> e.startsWith(".") ? e.substring(1) : e)
                        .map(e -> e.replaceAll("[^A-Za-z0-9]", ""))
                        .filter(e -> !e.isEmpty())
                        .reduce((a, b) -> a + "_" + b)
                        .orElse("beperkt");
                return Optional.of(INFO_PREFIX + "Alleen_" + joined.toUpperCase(Locale.ROOT) + INFO_SUFFIX);
            }
            if (!policy.allowSubfolders()) {
                return Optional.of(FILE_NO_SUBFOLDERS);
            }
            return Optional.of(FILE_GENERIC_RESTRICTED);
        }

        if (zaakNummer != null && !zaakNummer.isBlank()) {
            String safeZaak = zaakNummer.replaceAll("[^A-Za-z0-9._\\-]", "_");
            return Optional.of(INFO_PREFIX + "Zaak_" + safeZaak + INFO_SUFFIX);
        }
        return Optional.empty();
    }

    private static String renderFolderInfoText(DavCollection folder) {
        FolderWritePolicy policy = FolderWritePolicy.fromNode(folder);
        String zaakNummer = extractZaakNummer(folder);
        String base = policy.renderReadmeText(folder.path());
        if (zaakNummer == null || zaakNummer.isBlank()) {
            return base;
        }
        String header = "ZaakNummer         : " + zaakNummer + " (erft automatisch over op elk document in deze map)\r\n";
        int idx = base.indexOf("Bestanden aanmaken");
        if (idx > 0) {
            return base.substring(0, idx) + header + base.substring(idx);
        }
        return header + "\r\n" + base;
    }

    private static String extractZaakNummer(DavNode folder) {
        if (folder.customProperties() == null) {
            return null;
        }
        String direct = folder.customProperties().get(BuiltInFolderNamingConventionRule.PROP_ZAAK_NUMMER);
        if (direct != null && !direct.isBlank()) {
            return direct.trim();
        }
        for (Map.Entry<DavPropertyName, String> e : folder.customProperties().entrySet()) {
            if ("zaaknummer".equalsIgnoreCase(e.getKey().localName())
                    && e.getValue() != null && !e.getValue().isBlank()) {
                return e.getValue().trim();
            }
        }
        return null;
    }
}
