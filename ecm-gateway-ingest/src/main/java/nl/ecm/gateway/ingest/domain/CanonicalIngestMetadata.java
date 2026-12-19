package nl.ecm.gateway.ingest.domain;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import nl.ecm.gateway.core.domain.DavPropertyName;

/**
 * Canonical, standard-agnostic ingest metadata produced by any {@code MetadataSidecarParser}
 * (MDTO JSON, MDTO XML, and future European archival standards such as E-ARK CSIP / PREMIS).
 */
public record CanonicalIngestMetadata(
        String standard,
        String format,
        String sourceId,
        String name,
        String aggregationLevel,
        String classification,
        String documentType,
        String confidentiality,
        String retentionPeriod,
        String caseNumber,
        String checksumAlgorithm,
        String checksumValue,
        Map<String, String> extraAttributes,
        byte[] rawSidecarBytes
) {

    public static final String MDTO_NAMESPACE = "urn:mdto:meta";
    public static final String FILENET_NAMESPACE = "urn:filenet:p8:props";

    public CanonicalIngestMetadata {
        extraAttributes = extraAttributes == null ? Map.of() : Map.copyOf(extraAttributes);
        rawSidecarBytes = rawSidecarBytes == null ? new byte[0] : rawSidecarBytes.clone();
    }

    /**
     * Maps canonical sidecar fields into backend-agnostic {@link DavPropertyName} properties
     * (populating both {@code urn:mdto:meta} and standard gateway business attributes so metadata
     * badges in {@code /wopi/ui} and FileNet properties align automatically).
     */
    public Map<DavPropertyName, String> toDavProperties() {
        Map<DavPropertyName, String> props = new LinkedHashMap<>();
        putIfPresent(props, MDTO_NAMESPACE, "Standard", standard);
        putIfPresent(props, MDTO_NAMESPACE, "Format", format);
        putIfPresent(props, MDTO_NAMESPACE, "IdentificatieKenmerk", sourceId);
        putIfPresent(props, MDTO_NAMESPACE, "Naam", name);
        putIfPresent(props, MDTO_NAMESPACE, "Aggregatieniveau", aggregationLevel);
        putIfPresent(props, MDTO_NAMESPACE, "Classificatie", classification);
        putIfPresent(props, MDTO_NAMESPACE, "Waardering", retentionPeriod);
        putIfPresent(props, MDTO_NAMESPACE, "ChecksumAlgoritme", checksumAlgorithm);
        putIfPresent(props, MDTO_NAMESPACE, "ChecksumWaarde", checksumValue);

        // Standard gateway / FileNet business properties
        putIfPresent(props, FILENET_NAMESPACE, "ZaakNummer", caseNumber);
        putIfPresent(props, FILENET_NAMESPACE, "DocumentType", documentType);
        putIfPresent(props, FILENET_NAMESPACE, "Vertrouwelijkheid", confidentiality);

        for (Map.Entry<String, String> entry : extraAttributes.entrySet()) {
            putIfPresent(props, MDTO_NAMESPACE, entry.getKey(), entry.getValue());
        }
        return props;
    }

    public String rawSidecarAsString() {
        return new String(rawSidecarBytes, StandardCharsets.UTF_8);
    }

    private static void putIfPresent(Map<DavPropertyName, String> map, String ns, String localName, String value) {
        if (localName != null && !localName.isBlank() && value != null && !value.isBlank()) {
            map.put(new DavPropertyName(ns, localName.trim()), value.trim());
        }
    }
}
