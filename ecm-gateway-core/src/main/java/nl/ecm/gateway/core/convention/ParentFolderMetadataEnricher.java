package nl.ecm.gateway.core.convention;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.MetadataEnricher;

/**
 * Zero-click metadata enricher that automatically inherits business metadata (e.g. {@code ZaakNummer},
 * {@code KlantNummer}, {@code Afdeling}, {@code DossierId}, or any {@code urn:ecm:meta} property)
 * from ancestor folders onto newly created documents and subfolders.
 */
@ApplicationScoped
public class ParentFolderMetadataEnricher implements MetadataEnricher {

    public static final String META_NAMESPACE = "urn:ecm:meta";

    private static final Set<String> INHERITABLE_LOCAL_NAMES = Set.of(
            "zaaknummer",
            "klantnummer",
            "dossierid",
            "afdeling",
            "documenttype",
            "vertrouwelijkheid"
    );

    @Override
    public Map<DavPropertyName, String> enrichNewNode(
            GatewayPrincipal principal,
            DavPath nodePath,
            boolean isCollection,
            List<DavCollection> ancestors
    ) {
        if (ancestors == null || ancestors.isEmpty()) {
            return Map.of();
        }
        Map<DavPropertyName, String> inherited = new LinkedHashMap<>();
        // Ancestors are ordered nearest-parent first, so putIfAbsent lets closest folder win.
        for (DavCollection ancestor : ancestors) {
            if (ancestor.customProperties() == null) {
                continue;
            }
            for (Map.Entry<DavPropertyName, String> entry : ancestor.customProperties().entrySet()) {
                DavPropertyName key = entry.getKey();
                String val = entry.getValue();
                if (val == null || val.isBlank()) {
                    continue;
                }
                if (isInheritable(key)) {
                    inherited.putIfAbsent(key, val);
                }
            }
        }
        return inherited;
    }

    private static boolean isInheritable(DavPropertyName key) {
        if (FolderWritePolicy.POLICY_NAMESPACE.equals(key.namespaceUri())
                || FolderWritePolicy.INTERNAL_NAMESPACE.equals(key.namespaceUri())) {
            return false;
        }
        if (META_NAMESPACE.equals(key.namespaceUri())) {
            return true;
        }
        return INHERITABLE_LOCAL_NAMES.contains(key.localName().toLowerCase(Locale.ROOT));
    }
}
