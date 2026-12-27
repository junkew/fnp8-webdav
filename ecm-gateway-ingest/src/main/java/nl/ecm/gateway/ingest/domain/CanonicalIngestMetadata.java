package nl.ecm.gateway.ingest.domain;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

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

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof CanonicalIngestMetadata other)) {
            return false;
        }
        return Objects.equals(standard, other.standard)
                && Objects.equals(format, other.format)
                && Objects.equals(sourceId, other.sourceId)
                && Objects.equals(name, other.name)
                && Objects.equals(aggregationLevel, other.aggregationLevel)
                && Objects.equals(classification, other.classification)
                && Objects.equals(documentType, other.documentType)
                && Objects.equals(confidentiality, other.confidentiality)
                && Objects.equals(retentionPeriod, other.retentionPeriod)
                && Objects.equals(caseNumber, other.caseNumber)
                && Objects.equals(checksumAlgorithm, other.checksumAlgorithm)
                && Objects.equals(checksumValue, other.checksumValue)
                && Objects.equals(extraAttributes, other.extraAttributes)
                && Arrays.equals(rawSidecarBytes, other.rawSidecarBytes);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(standard, format, sourceId, name, aggregationLevel, classification,
                documentType, confidentiality, retentionPeriod, caseNumber,
                checksumAlgorithm, checksumValue, extraAttributes);
        return 31 * result + Arrays.hashCode(rawSidecarBytes);
    }

    @Override
    public String toString() {
        return "CanonicalIngestMetadata[standard=" + standard
                + ", format=" + format
                + ", sourceId=" + sourceId
                + ", name=" + name
                + ", rawSidecarBytes=" + rawSidecarBytes.length + "B]";
    }
}
