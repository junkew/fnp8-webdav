package nl.ecm.gateway.ingest.sidecar;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.ingest.domain.CanonicalIngestMetadata;
import nl.ecm.gateway.ingest.port.MetadataSidecarParser;

/**
 * Parses Dutch Nationaal Archief MDTO sidecar files encoded as JSON ({@code .mdto}).
 *
 * <p>Accepts both structured MDTO objects ({@code identificatie.identificatieKenmerk},
 * {@code checksum.checksumAlgoritme}, {@code checksum.checksumWaarde}) and flat convenience keys.
 */
public class MdtoJsonSidecarParser implements MetadataSidecarParser {

    private static final Set<String> HANDLED_KEYS = Set.of(
            "standard", "identificatie", "identificatieKenmerk", "id",
            "naam", "aggregatieniveau", "classificatie", "documentType",
            "beperkingGebruik", "vertrouwelijkheid", "waardering", "bewaartermijn",
            "zaakNummer", "checksum", "checksumAlgoritme", "checksumWaarde", "sha256"
    );

    @Override
    public String standardName() {
        return "MDTO";
    }

    @Override
    public boolean supports(Path sidecarFile, byte[] rawBytes) {
        if (sidecarFile == null || rawBytes == null || rawBytes.length == 0) {
            return false;
        }
        String lower = sidecarFile.getFileName().toString().toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".mdto") && !lower.endsWith(".mtdo") && !lower.endsWith(".mdto.json")) {
            return false;
        }
        String trimmed = new String(rawBytes, StandardCharsets.UTF_8).trim();
        return trimmed.startsWith("{");
    }

    @Override
    public CanonicalIngestMetadata parse(Path sidecarFile, byte[] rawBytes) {
        String text = new String(rawBytes, StandardCharsets.UTF_8).trim();
        JsonObject root = new JsonObject(text);
        JsonObject body = root.containsKey("mdto") && root.getValue("mdto") instanceof JsonObject nested
                ? nested
                : root;

        String standard = body.getString("standard", "MDTO-1.0");
        String sourceId = extractId(body);
        String name = body.getString("naam", "");
        String aggregationLevel = body.getString("aggregatieniveau", "");
        String classification = body.getString("classificatie", "");
        String documentType = body.getString("documentType", "");
        String confidentiality = firstNonBlank(
                body.getString("vertrouwelijkheid"),
                extractBegripLabel(body.getValue("beperkingGebruik"))
        );
        String retentionPeriod = firstNonBlank(
                body.getString("waardering"),
                body.getString("bewaartermijn")
        );
        String caseNumber = body.getString("zaakNummer", "");

        String checksumAlg = "";
        String checksumVal = "";
        if (body.getValue("checksum") instanceof JsonObject cs) {
            checksumAlg = cs.getString("checksumAlgoritme", cs.getString("algoritme", "SHA-256"));
            checksumVal = cs.getString("checksumWaarde", cs.getString("waarde", ""));
        } else {
            checksumAlg = body.getString("checksumAlgoritme", body.containsKey("sha256") ? "SHA-256" : "");
            checksumVal = firstNonBlank(body.getString("checksumWaarde"), body.getString("sha256"));
        }

        if (sourceId.isBlank() && name.isBlank()) {
            throw new IllegalArgumentException("MDTO JSON sidecar '" + sidecarFile.getFileName()
                    + "' mist verplichte velden 'identificatieKenmerk' of 'naam'.");
        }

        Map<String, String> extra = new LinkedHashMap<>();
        for (String key : body.fieldNames()) {
            if (HANDLED_KEYS.contains(key)) {
                continue;
            }
            Object val = body.getValue(key);
            if (val instanceof String || val instanceof Number || val instanceof Boolean) {
                extra.put(key, String.valueOf(val));
            }
        }

        return new CanonicalIngestMetadata(
                standard,
                "JSON",
                sourceId,
                name,
                aggregationLevel,
                classification,
                documentType,
                confidentiality,
                retentionPeriod,
                caseNumber,
                checksumAlg,
                checksumVal,
                extra,
                rawBytes
        );
    }

    private static String extractId(JsonObject body) {
        if (body.getValue("identificatie") instanceof JsonObject idObj) {
            return firstNonBlank(idObj.getString("identificatieKenmerk"), idObj.getString("kenmerk"));
        }
        return firstNonBlank(body.getString("identificatieKenmerk"), body.getString("id"));
    }

    private static String extractBegripLabel(Object value) {
        if (value instanceof String s) {
            return s;
        }
        if (value instanceof JsonObject obj) {
            return firstNonBlank(obj.getString("begripLabel"), obj.getString("label"), obj.getString("type"));
        }
        return "";
    }

    private static String firstNonBlank(String... candidates) {
        for (String c : candidates) {
            if (c != null && !c.isBlank()) {
                return c.trim();
            }
        }
        return "";
    }
}
