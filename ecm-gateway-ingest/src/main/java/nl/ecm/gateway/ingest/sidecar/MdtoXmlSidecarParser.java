package nl.ecm.gateway.ingest.sidecar;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import nl.ecm.gateway.ingest.domain.CanonicalIngestMetadata;
import nl.ecm.gateway.ingest.port.MetadataSidecarParser;
import org.w3c.dom.Document;
import org.w3c.dom.NodeList;

/**
 * XXE-hardened DOM parser for Dutch Nationaal Archief MDTO sidecar files encoded as XML ({@code .mdto} / {@code .mdto.xml}).
 */
public class MdtoXmlSidecarParser implements MetadataSidecarParser {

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
        if (!lower.endsWith(".mdto") && !lower.endsWith(".mtdo") && !lower.endsWith(".mdto.xml")) {
            return false;
        }
        String trimmed = new String(rawBytes, StandardCharsets.UTF_8).trim();
        return trimmed.startsWith("<");
    }

    @Override
    public CanonicalIngestMetadata parse(Path sidecarFile, byte[] rawBytes) {
        try {
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setNamespaceAware(true);
            dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);

            DocumentBuilder builder = dbf.newDocumentBuilder();
            Document doc = builder.parse(new ByteArrayInputStream(rawBytes));

            String sourceId = firstTagText(doc, "identificatieKenmerk", "id");
            String name = firstTagText(doc, "naam");
            String aggregationLevel = firstTagText(doc, "aggregatieniveau");
            String classification = firstTagText(doc, "classificatie");
            String documentType = firstTagText(doc, "documentType");
            String confidentiality = firstTagText(doc, "vertrouwelijkheid", "beperkingGebruik");
            String retentionPeriod = firstTagText(doc, "waardering", "bewaartermijn");
            String caseNumber = firstTagText(doc, "zaakNummer");
            String checksumAlg = firstTagText(doc, "checksumAlgoritme");
            String checksumVal = firstTagText(doc, "checksumWaarde");

            if (sourceId.isBlank() && name.isBlank()) {
                throw new IllegalArgumentException("MDTO XML sidecar '" + sidecarFile.getFileName()
                        + "' mist verplichte elementen <identificatieKenmerk> of <naam>.");
            }

            return new CanonicalIngestMetadata(
                    "MDTO-1.0",
                    "XML",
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
                    Map.of(),
                    rawBytes
            );
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Ongeldige MDTO XML in '" + sidecarFile.getFileName() + "': " + e.getMessage(), e);
        }
    }

    private static String firstTagText(Document doc, String... localNames) {
        for (String name : localNames) {
            NodeList nodes = doc.getElementsByTagNameNS("*", name);
            if (nodes.getLength() == 0) {
                nodes = doc.getElementsByTagName(name);
            }
            if (nodes.getLength() > 0 && nodes.item(0).getTextContent() != null) {
                String val = nodes.item(0).getTextContent().trim();
                if (!val.isEmpty()) {
                    return val;
                }
            }
        }
        return "";
    }
}
