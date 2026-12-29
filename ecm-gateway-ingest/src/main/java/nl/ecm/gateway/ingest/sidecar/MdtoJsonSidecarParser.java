package nl.ecm.gateway.ingest.sidecar;

import java.nio.file.Path;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.json.CoreJson;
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
        String trimmed = MdtoXmlSidecarParser.stripUtf8Bom(rawBytes).trim();
        return trimmed.startsWith("{");
    }

    @Override
    public CanonicalIngestMetadata parse(Path sidecarFile, byte[] rawBytes) {
        String text = MdtoXmlSidecarParser.stripUtf8Bom(rawBytes).trim();
        ObjectNode root = CoreJson.parseObject(text);
        ObjectNode nested = CoreJson.getObject(root, "mdto");
        ObjectNode body = nested != null ? nested : root;

        String standard = CoreJson.getString(body, "standard", "MDTO-1.0");
        String sourceId = extractId(body);
        String name = CoreJson.getString(body, "naam", "");
        String aggregationLevel = CoreJson.getString(body, "aggregatieniveau", "");
        String classification = CoreJson.getString(body, "classificatie", "");
        String documentType = CoreJson.getString(body, "documentType", "");
        String confidentiality = firstNonBlank(
                CoreJson.getString(body, "vertrouwelijkheid"),
                extractBegripLabel(body.get("beperkingGebruik"))
        );
        String retentionPeriod = firstNonBlank(
                CoreJson.getString(body, "waardering"),
                CoreJson.getString(body, "bewaartermijn")
        );
        String caseNumber = CoreJson.getString(body, "zaakNummer", "");

        String checksumAlg = "";
        String checksumVal = "";
        ObjectNode cs = CoreJson.getObject(body, "checksum");
        if (cs != null) {
            checksumAlg = CoreJson.getString(cs, "checksumAlgoritme", CoreJson.getString(cs, "algoritme", "SHA-256"));
            checksumVal = CoreJson.getString(cs, "checksumWaarde", CoreJson.getString(cs, "waarde", ""));
        } else {
            checksumAlg = CoreJson.getString(body, "checksumAlgoritme", body.has("sha256") ? "SHA-256" : "");
            checksumVal = firstNonBlank(CoreJson.getString(body, "checksumWaarde"), CoreJson.getString(body, "sha256"));
        }

        if (sourceId.isBlank() && name.isBlank()) {
            throw new IllegalArgumentException("MDTO JSON sidecar '" + sidecarFile.getFileName()
                    + "' mist verplichte velden 'identificatieKenmerk' of 'naam'.");
        }

        Map<String, String> extra = new LinkedHashMap<>();
        Iterator<Map.Entry<String, JsonNode>> fields = body.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> entry = fields.next();
            String key = entry.getKey();
            if (HANDLED_KEYS.contains(key)) {
                continue;
            }
            JsonNode val = entry.getValue();
            if (val != null && (val.isTextual() || val.isNumber() || val.isBoolean())) {
                extra.put(key, val.asText());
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

    private static String extractId(ObjectNode body) {
        ObjectNode idObj = CoreJson.getObject(body, "identificatie");
        if (idObj != null) {
            return firstNonBlank(CoreJson.getString(idObj, "identificatieKenmerk"), CoreJson.getString(idObj, "kenmerk"));
        }
        return firstNonBlank(CoreJson.getString(body, "identificatieKenmerk"), CoreJson.getString(body, "id"));
    }

    private static String extractBegripLabel(JsonNode value) {
        if (value == null || value.isNull()) {
            return "";
        }
        if (value.isTextual()) {
            return value.asText();
        }
        if (value instanceof ObjectNode obj) {
            return firstNonBlank(
                    CoreJson.getString(obj, "begripLabel"),
                    CoreJson.getString(obj, "label"),
                    CoreJson.getString(obj, "type")
            );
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
