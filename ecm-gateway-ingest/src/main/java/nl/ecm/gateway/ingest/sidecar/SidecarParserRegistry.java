package nl.ecm.gateway.ingest.sidecar;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;

import nl.ecm.gateway.ingest.domain.CanonicalIngestMetadata;
import nl.ecm.gateway.ingest.port.MetadataSidecarParser;

/**
 * Registry dispatching sidecar files (MDTO JSON, MDTO XML, and future EU standards like E-ARK)
 * to the matching {@link MetadataSidecarParser}.
 */
public class SidecarParserRegistry {

    private final List<MetadataSidecarParser> parsers;

    public SidecarParserRegistry(List<MetadataSidecarParser> parsers) {
        this.parsers = List.copyOf(parsers);
    }

    public static SidecarParserRegistry defaultRegistry() {
        return new SidecarParserRegistry(List.of(
                new MdtoJsonSidecarParser(),
                new MdtoXmlSidecarParser()
        ));
    }

    public static boolean isSidecarFile(Path file) {
        if (file == null || file.getFileName() == null) {
            return false;
        }
        String lower = file.getFileName().toString().toLowerCase(Locale.ROOT);
        return lower.endsWith(".mdto")
                || lower.endsWith(".mtdo")
                || lower.endsWith(".mdto.json")
                || lower.endsWith(".mdto.xml");
    }

    public CanonicalIngestMetadata parse(Path sidecarFile) throws IOException {
        byte[] raw = Files.readAllBytes(sidecarFile);
        for (MetadataSidecarParser parser : parsers) {
            if (parser.supports(sidecarFile, raw)) {
                return parser.parse(sidecarFile, raw);
            }
        }
        throw new IllegalArgumentException("Geen geschikte sidecar-parser gevonden voor: " + sidecarFile.getFileName());
    }
}
