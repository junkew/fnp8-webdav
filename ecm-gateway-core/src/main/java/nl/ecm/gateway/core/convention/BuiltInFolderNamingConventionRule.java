package nl.ecm.gateway.core.convention;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.port.NamingConventionRule;

/**
 * Built-in smart <strong>folder</strong> naming conventions using strictly Windows Explorer-safe
 * prefixes ({@code @structuur Naam}, {@code [structuur] Naam}, {@code structuur__Naam} — no colons {@code :}).
 *
 * <ul>
 *   <li>{@code @structuur <naam>} — structure-only folder (subfolders allowed, no loose files).</li>
 *   <li>{@code @pdf <naam>} — only {@code .pdf} files allowed.</li>
 *   <li>{@code @office <naam>} — only {@code .docx, .xlsx, .pptx, .pdf} files allowed.</li>
 *   <li>{@code @archief <naam>} — read-only archive folder (no new files or subfolders).</li>
 *   <li>{@code @zaak=<nummer> [naam]} — tags folder with {@code ZaakNummer=<nummer>} inherited by child documents.</li>
 * </ul>
 */
@ApplicationScoped
public class BuiltInFolderNamingConventionRule implements NamingConventionRule {

    public static final String FILENET_NS = "urn:filenet:p8:props";
    public static final DavPropertyName PROP_ZAAK_NUMMER = new DavPropertyName(FILENET_NS, "ZaakNummer");
    public static final DavPropertyName PROP_FOLDER_TYPE = new DavPropertyName(FolderWritePolicy.POLICY_NAMESPACE, "folderType");

    // Windows-safe dossier template prefix (no colons):
    // @dossier=Z-2026-0050 Bakker | [dossier=Z-2026-0050] Bakker | @dossier Bakker | [dossier] Bakker
    private static final Pattern DOSSIER_WITH_ID_PATTERN = Pattern.compile(
            "^(?:@dossier=|\\[dossier=)([A-Za-z0-9._\\-]++)\\]?(?:\\s++|__)?(.*+)$",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern DOSSIER_SIMPLE_PATTERN = Pattern.compile(
            "^(?:@dossier(?:\\s++|__)|\\[dossier\\]\\s++|dossier__)(.++)$",
            Pattern.CASE_INSENSITIVE
    );

    // Windows-safe zaak folder prefix (no colons): @zaak=Z-2026-0042 KlantA | [zaak=Z-2026-0042] KlantA | zaak=Z-2026-0042
    private static final Pattern ZAAK_PATTERN = Pattern.compile(
            "^(?:@zaak=|\\[zaak=|zaak=)([A-Za-z0-9._\\-]++)\\]?(?:\\s++|__)?(.*+)$",
            Pattern.CASE_INSENSITIVE
    );

    // Windows-safe folder keyword prefix (no colons): @structuur Naam | [structuur] Naam | structuur__Naam
    private static final Pattern KEYWORD_PATTERN = Pattern.compile(
            "^(?:@(structuur|pdf|office|archief)(?:\\s++|__)|\\[(structuur|pdf|office|archief)\\]\\s++|(structuur|pdf|office|archief)__)(.++)$",
            Pattern.CASE_INSENSITIVE
    );

    @Override
    public Optional<ConventionMatch> matchFolderName(DavPath parentPath, String rawFolderName) {
        if (rawFolderName == null || rawFolderName.isBlank()) {
            return Optional.empty();
        }
        String trimmed = rawFolderName.trim();

        Matcher dossierWithId = DOSSIER_WITH_ID_PATTERN.matcher(trimmed);
        if (dossierWithId.matches()) {
            String zaakNr = dossierWithId.group(1).trim();
            String remainder = dossierWithId.group(2) == null ? "" : dossierWithId.group(2).trim();
            String cleanName = remainder.isEmpty() ? zaakNr : remainder;
            return Optional.of(buildDossierTemplateMatch(cleanName, zaakNr));
        }

        Matcher dossierSimple = DOSSIER_SIMPLE_PATTERN.matcher(trimmed);
        if (dossierSimple.matches()) {
            String cleanName = dossierSimple.group(1).trim();
            if (!cleanName.isEmpty()) {
                return Optional.of(buildDossierTemplateMatch(cleanName, null));
            }
        }

        Matcher zaak = ZAAK_PATTERN.matcher(trimmed);
        if (zaak.matches()) {
            String zaakNr = zaak.group(1).trim();
            String remainder = zaak.group(2) == null ? "" : zaak.group(2).trim();
            String cleanName = remainder.isEmpty() ? zaakNr : remainder;
            Map<DavPropertyName, String> extra = new LinkedHashMap<>();
            extra.put(PROP_ZAAK_NUMMER, zaakNr);
            return Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.empty(),
                    extra,
                    "Map-conventie '@zaak=" + zaakNr + "' toegepast: ZaakNummer=" + zaakNr
                            + " (wordt automatisch overgeërfd op documenten)"
            ));
        }

        Matcher kw = KEYWORD_PATTERN.matcher(trimmed);
        if (!kw.matches()) {
            return Optional.empty();
        }
        String keyword = firstNonNull(kw.group(1), kw.group(2), kw.group(3)).toLowerCase(Locale.ROOT);
        String cleanName = kw.group(4).trim();
        if (cleanName.isEmpty()) {
            return Optional.empty();
        }

        return switch (keyword) {
            case "structuur" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.of(new FolderWritePolicy(
                            false,
                            true,
                            List.of(),
                            "Structuurmap: plaats bestanden in een onderliggende map."
                    )),
                    Map.of(PROP_FOLDER_TYPE, "structuur"),
                    "Map-conventie '@structuur' toegepast: alleen submappen toegestaan, geen losse bestanden."
            ));
            case "pdf" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.of(new FolderWritePolicy(
                            true,
                            true,
                            List.of(".pdf"),
                            "PDF-map: alleen PDF-bestanden zijn toegestaan."
                    )),
                    Map.of(PROP_FOLDER_TYPE, "pdf"),
                    "Map-conventie '@pdf' toegepast: alleen .pdf-bestanden toegestaan."
            ));
            case "office" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.of(new FolderWritePolicy(
                            true,
                            true,
                            List.of(".docx", ".xlsx", ".pptx", ".pdf"),
                            "Office-map: alleen Office-documenten (.docx, .xlsx, .pptx) en .pdf zijn toegestaan."
                    )),
                    Map.of(PROP_FOLDER_TYPE, "office"),
                    "Map-conventie '@office' toegepast: alleen Office-documenten en .pdf toegestaan."
            ));
            case "archief" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.of(new FolderWritePolicy(
                            false,
                            false,
                            List.of(),
                            "Archiefmap (alleen-lezen): geen nieuwe bestanden of submappen toegestaan."
                    )),
                    Map.of(PROP_FOLDER_TYPE, "archief"),
                    "Map-conventie '@archief' toegepast: afgesloten alleen-lezen archiefmap."
            ));
            default -> Optional.empty();
        };
    }

    private static ConventionMatch buildDossierTemplateMatch(String cleanName, String zaakNr) {
        Map<DavPropertyName, String> extra = new LinkedHashMap<>();
        extra.put(PROP_FOLDER_TYPE, "dossier");
        if (zaakNr != null && !zaakNr.isBlank()) {
            extra.put(PROP_ZAAK_NUMMER, zaakNr);
        }

        List<TemplateSubfolder> subfolders = List.of(
                new TemplateSubfolder(
                        "01-Werkdocumenten",
                        Optional.of(new FolderWritePolicy(
                                true, true, List.of(".docx", ".xlsx", ".pptx", ".pdf"),
                                "Werkdocumenten: alleen Office-documenten (.docx, .xlsx, .pptx) en .pdf toegestaan."
                        )),
                        Map.of(PROP_FOLDER_TYPE, "office")
                ),
                new TemplateSubfolder(
                        "02-Facturen",
                        Optional.of(new FolderWritePolicy(
                                true, true, List.of(".pdf"),
                                "Facturen: alleen .pdf-bestanden toegestaan."
                        )),
                        Map.of(PROP_FOLDER_TYPE, "pdf")
                ),
                new TemplateSubfolder(
                        "03-Definitief",
                        Optional.of(new FolderWritePolicy(
                                false, false, List.of(),
                                "Definitief archief (alleen-lezen): geen nieuwe bestanden of submappen toegestaan."
                        )),
                        Map.of(PROP_FOLDER_TYPE, "archief")
                )
        );

        String summary = (zaakNr != null && !zaakNr.isBlank())
                ? "Dossier-sjabloon '@dossier=" + zaakNr + "' toegepast: 3 standaard submappen aangemaakt met ZaakNummer=" + zaakNr
                : "Dossier-sjabloon '@dossier' toegepast: 3 standaard submappen (01-Werkdocumenten, 02-Facturen, 03-Definitief) aangemaakt.";

        return new ConventionMatch(cleanName, Optional.empty(), extra, summary, subfolders);
    }

    private static String firstNonNull(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return "";
    }
}
