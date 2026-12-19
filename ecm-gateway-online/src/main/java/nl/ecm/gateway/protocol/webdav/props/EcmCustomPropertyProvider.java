package nl.ecm.gateway.protocol.webdav.props;

import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.protocol.webdav.xml.DavNamespaces;

/**
 * Exposes ECM metadata and dead properties (FileNet, OpenText, or custom namespaces) on {@code PROPFIND}.
 */
@ApplicationScoped
public class EcmCustomPropertyProvider implements PropertyProvider {

    private static final DavPropertyName ECM_ID = new DavPropertyName(DavNamespaces.FILENET, "Id");
    private static final DavPropertyName ECM_VERSION = new DavPropertyName(DavNamespaces.FILENET, "VersionLabel");
    private static final DavPropertyName ECM_CHECKED_OUT = new DavPropertyName(DavNamespaces.FILENET, "CheckedOut");

    @Override
    public Set<DavPropertyName> allPropNames(DavNode node) {
        Set<DavPropertyName> names = new LinkedHashSet<>();
        names.add(ECM_ID);
        if (node instanceof DavDocument) {
            names.add(ECM_VERSION);
            names.add(ECM_CHECKED_OUT);
        }
        for (DavPropertyName prop : node.customProperties().keySet()) {
            if (!FolderWritePolicy.INTERNAL_NAMESPACE.equals(prop.namespaceUri())) {
                names.add(prop);
            }
        }
        return names;
    }

    @Override
    public Optional<DavPropertyValue> read(DavNode node, DavPropertyName name) {
        if (FolderWritePolicy.INTERNAL_NAMESPACE.equals(name.namespaceUri())) {
            return Optional.empty();
        }
        if (ECM_ID.equals(name)) {
            return Optional.of(DavPropertyValue.text(node.id()));
        }
        if (node instanceof DavDocument doc) {
            if (ECM_VERSION.equals(name)) {
                return Optional.of(DavPropertyValue.text(doc.versionLabel()));
            }
            if (ECM_CHECKED_OUT.equals(name)) {
                return Optional.of(DavPropertyValue.text(String.valueOf(doc.checkedOut())));
            }
        }
        String customValue = node.customProperties().get(name);
        if (customValue != null) {
            return Optional.of(DavPropertyValue.text(customValue));
        }
        return Optional.empty();
    }
}
