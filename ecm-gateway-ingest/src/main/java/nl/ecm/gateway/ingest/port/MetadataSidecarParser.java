package nl.ecm.gateway.ingest.port;

import java.nio.file.Path;

import nl.ecm.gateway.ingest.domain.CanonicalIngestMetadata;

/**
 * Pluggable Strategy Port for parsing sidecar metadata files (MDTO JSON, MDTO XML, and future
 * European archival standards such as E-ARK CSIP / PREMIS) into {@link CanonicalIngestMetadata}.
 */
public interface MetadataSidecarParser {

    String standardName();

    boolean supports(Path sidecarFile, byte[] rawBytes);

    CanonicalIngestMetadata parse(Path sidecarFile, byte[] rawBytes);
}
