package nl.fnp8.webdav.protocol.props;

import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import nl.fnp8.webdav.protocol.xml.DavNamespaces;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.DavPropertyName;

/**
 * Exposes FileNet P8 metadata and dead properties under {@code urn:filenet:p8:props} (and any custom XML namespace).
 */
@ApplicationScoped
public class FileNetCustomPropertyProvider implements PropertyProvider {

    private static final DavPropertyName FN_ID = new DavPropertyName(DavNamespaces.FILENET, "Id");
    private static final DavPropertyName FN_VERSION = new DavPropertyName(DavNamespaces.FILENET, "VersionLabel");
    private static final DavPropertyName FN_CHECKED_OUT = new DavPropertyName(DavNamespaces.FILENET, "CheckedOut");

    @Override
    public Set<DavPropertyName> allPropNames(DavNode node) {
        Set<DavPropertyName> names = new LinkedHashSet<>();
        names.add(FN_ID);
        if (node instanceof DavDocument) {
            names.add(FN_VERSION);
            names.add(FN_CHECKED_OUT);
        }
        names.addAll(node.customProperties().keySet());
        return names;
    }

    @Override
    public Optional<DavPropertyValue> read(DavNode node, DavPropertyName name) {
        if (FN_ID.equals(name)) {
            return Optional.of(DavPropertyValue.text(node.id()));
        }
        if (node instanceof DavDocument doc) {
            if (FN_VERSION.equals(name)) {
                return Optional.of(DavPropertyValue.text(doc.versionLabel()));
            }
            if (FN_CHECKED_OUT.equals(name)) {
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
