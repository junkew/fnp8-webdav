package nl.ecm.gateway.core.port;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;

/**
 * Chain-of-Responsibility / Policy Port interpreting smart naming conventions (action prefixes)
 * when creating or renaming folders/documents — e.g. {@code @structuur Klanten} or
 * {@code @dossier=Z-2026-0050 Bakker}.
 */
public interface NamingConventionRule {

    record TemplateSubfolder(
            String name,
            Optional<FolderWritePolicy> folderPolicy,
            Map<DavPropertyName, String> extraProperties
    ) {
        public TemplateSubfolder {
            folderPolicy = folderPolicy == null ? Optional.empty() : folderPolicy;
            extraProperties = extraProperties == null ? Map.of() : Map.copyOf(extraProperties);
        }
    }

    record ConventionMatch(
            String cleanName,
            Optional<FolderWritePolicy> folderPolicy,
            Map<DavPropertyName, String> extraProperties,
            String summary,
            List<TemplateSubfolder> templateSubfolders
    ) {
        public ConventionMatch {
            folderPolicy = folderPolicy == null ? Optional.empty() : folderPolicy;
            extraProperties = extraProperties == null ? Map.of() : Map.copyOf(extraProperties);
            summary = summary == null ? "" : summary;
            templateSubfolders = templateSubfolders == null ? List.of() : List.copyOf(templateSubfolders);
        }

        public ConventionMatch(
                String cleanName,
                Optional<FolderWritePolicy> folderPolicy,
                Map<DavPropertyName, String> extraProperties,
                String summary
        ) {
            this(cleanName, folderPolicy, extraProperties, summary, List.of());
        }
    }

    default Optional<ConventionMatch> matchFolderName(DavPath parentPath, String rawFolderName) {
        return Optional.empty();
    }

    default Optional<ConventionMatch> matchFileName(DavPath parentPath, String rawFileName) {
        return Optional.empty();
    }
}
