package nl.ecm.gateway.core.convention;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.port.NamingConventionRule;

/**
 * Built-in smart <strong>file</strong> naming conventions using strictly Windows Explorer-safe
 * prefixes ({@code @prefix Bestand.ext} or {@code [prefix] Bestand.ext} — no colons {@code :}).
 *
 * <ul>
 *   <li>{@code @vertrouwelijk <bestand>} — strips prefix and sets {@code Vertrouwelijkheid=Vertrouwelijk}.</li>
 *   <li>{@code @intern <bestand>} — strips prefix and sets {@code Vertrouwelijkheid=Intern}.</li>
 *   <li>{@code @openbaar <bestand>} — strips prefix and sets {@code Vertrouwelijkheid=Openbaar}.</li>
 *   <li>{@code @definitief <bestand>} — strips prefix and sets {@code DocumentStatus=Definitief}.</li>
 *   <li>{@code @concept <bestand>} — strips prefix and sets {@code DocumentStatus=Concept}.</li>
 *   <li>{@code @type=<soort> <bestand>} — strips prefix and sets {@code DocumentType=<soort>}.</li>
 *   <li>{@code @zaak=<nr> <bestand>} — strips prefix and sets {@code ZaakNummer=<nr>}.</li>
 * </ul>
 */
@ApplicationScoped
public class BuiltInFileNamingConventionRule implements NamingConventionRule {

    public static final String FILENET_NS = "urn:filenet:p8:props";
    public static final DavPropertyName PROP_VERTROUWELIJKHEID = new DavPropertyName(FILENET_NS, "Vertrouwelijkheid");
    public static final DavPropertyName PROP_DOCUMENT_STATUS = new DavPropertyName(FILENET_NS, "DocumentStatus");
    public static final DavPropertyName PROP_DOCUMENT_TYPE = new DavPropertyName(FILENET_NS, "DocumentType");
    public static final DavPropertyName PROP_ZAAK_NUMMER = new DavPropertyName(FILENET_NS, "ZaakNummer");

    // Windows-safe key=value prefix on files: @type=Factuur 2026.pdf | [type=Factuur] 2026.pdf | @zaak=Z-2026-0042 Bijlage.pdf
    private static final Pattern KEY_VALUE_PATTERN = Pattern.compile(
            "^(?:@(type|zaak)=([A-Za-z0-9._\\-]++)(?:\\s++|__)|\\[(type|zaak)=([A-Za-z0-9._\\-]++)\\]\\s++)(.++)$",
            Pattern.CASE_INSENSITIVE
    );

    // Windows-safe keyword prefix on files: @vertrouwelijk Contract.pdf | [definitief] Rapport.docx | concept__Memo.docx
    private static final Pattern KEYWORD_PATTERN = Pattern.compile(
            "^(?:@(vertrouwelijk|intern|openbaar|definitief|concept)(?:\\s++|__)|\\[(vertrouwelijk|intern|openbaar|definitief|concept)\\]\\s++|(vertrouwelijk|intern|openbaar|definitief|concept)__)(.++)$",
            Pattern.CASE_INSENSITIVE
    );

    @Override
    public Optional<ConventionMatch> matchFileName(DavPath parentPath, String rawFileName) {
        if (rawFileName == null || rawFileName.isBlank()) {
            return Optional.empty();
        }
        String trimmed = rawFileName.trim();

        Matcher kv = KEY_VALUE_PATTERN.matcher(trimmed);
        if (kv.matches()) {
            String key = firstNonNull(kv.group(1), kv.group(3)).toLowerCase(Locale.ROOT);
            String value = firstNonNull(kv.group(2), kv.group(4)).trim();
            String cleanName = kv.group(5).trim();
            if (cleanName.isEmpty()) {
                return Optional.empty();
            }
            Map<DavPropertyName, String> extra = new LinkedHashMap<>();
            if ("type".equals(key)) {
                extra.put(PROP_DOCUMENT_TYPE, value);
                return Optional.of(new ConventionMatch(
                        cleanName,
                        Optional.empty(),
                        extra,
                        "Bestand-conventie '@type=" + value + "' toegepast: DocumentType=" + value
                ));
            }
            if ("zaak".equals(key)) {
                extra.put(PROP_ZAAK_NUMMER, value);
                return Optional.of(new ConventionMatch(
                        cleanName,
                        Optional.empty(),
                        extra,
                        "Bestand-conventie '@zaak=" + value + "' toegepast: ZaakNummer=" + value
                ));
            }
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
            case "vertrouwelijk" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.empty(),
                    Map.of(PROP_VERTROUWELIJKHEID, "Vertrouwelijk"),
                    "Bestand-conventie '@vertrouwelijk' toegepast: Vertrouwelijkheid=Vertrouwelijk"
            ));
            case "intern" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.empty(),
                    Map.of(PROP_VERTROUWELIJKHEID, "Intern"),
                    "Bestand-conventie '@intern' toegepast: Vertrouwelijkheid=Intern"
            ));
            case "openbaar" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.empty(),
                    Map.of(PROP_VERTROUWELIJKHEID, "Openbaar"),
                    "Bestand-conventie '@openbaar' toegepast: Vertrouwelijkheid=Openbaar"
            ));
            case "definitief" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.empty(),
                    Map.of(PROP_DOCUMENT_STATUS, "Definitief"),
                    "Bestand-conventie '@definitief' toegepast: DocumentStatus=Definitief"
            ));
            case "concept" -> Optional.of(new ConventionMatch(
                    cleanName,
                    Optional.empty(),
                    Map.of(PROP_DOCUMENT_STATUS, "Concept"),
                    "Bestand-conventie '@concept' toegepast: DocumentStatus=Concept"
            ));
            default -> Optional.empty();
        };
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
