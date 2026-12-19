package nl.ecm.gateway.protocol.webdav.props;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.protocol.webdav.xml.DavNamespaces;
import nl.ecm.gateway.protocol.webdav.xml.LockResponseWriter;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;

/**
 * Core RFC 4918 Class 1 + Class 2 (and DeltaV basic state) {@code DAV:} live property provider.
 */
@ApplicationScoped
public class CoreDavPropertyProvider implements PropertyProvider {

    private static final DateTimeFormatter ISO_8601 = DateTimeFormatter.ISO_INSTANT.withZone(ZoneOffset.UTC);

    private static final String SUPPORTED_LOCK_XML =
            "<D:lockentry><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>"
                    + "<D:lockentry><D:lockscope><D:shared/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockentry>";

    @Inject
    LockManager lockManager;

    @Override
    public Set<DavPropertyName> allPropNames(DavNode node) {
        Set<DavPropertyName> names = new LinkedHashSet<>();
        names.add(dav("displayname"));
        names.add(dav("resourcetype"));
        names.add(dav("creationdate"));
        names.add(dav("getlastmodified"));
        names.add(dav("getetag"));
        names.add(dav("supportedlock"));
        names.add(dav("lockdiscovery"));
        if (node instanceof DavDocument) {
            names.add(dav("getcontentlength"));
            names.add(dav("getcontenttype"));
            names.add(dav("version-name"));
        }
        return names;
    }

    @Override
    public Optional<DavPropertyValue> read(DavNode node, DavPropertyName name) {
        if (!DavNamespaces.DAV.equals(name.namespaceUri())) {
            return Optional.empty();
        }
        return switch (name.localName()) {
            case "displayname" -> Optional.of(DavPropertyValue.text(node.displayName()));
            case "resourcetype" -> Optional.of(
                    node.isCollection() ? DavPropertyValue.xml("<D:collection/>") : DavPropertyValue.xml("")
            );
            case "creationdate" -> Optional.of(DavPropertyValue.text(
                    node.createdAt() != null ? ISO_8601.format(node.createdAt().truncatedTo(ChronoUnit.SECONDS)) : ""
            ));
            case "getlastmodified" -> Optional.of(DavPropertyValue.text(DavContext.formatHttpDate(node.lastModifiedAt())));
            case "getetag" -> Optional.of(DavPropertyValue.text(node.etag()));
            case "supportedlock" -> Optional.of(DavPropertyValue.xml(SUPPORTED_LOCK_XML));
            case "lockdiscovery" -> Optional.of(DavPropertyValue.xml(
                    LockResponseWriter.writeLockDiscoveryFragment(lockManager.activeLocksFor(node.path()))
            ));
            case "getcontentlength" -> node instanceof DavDocument doc
                    ? Optional.of(DavPropertyValue.text(String.valueOf(doc.contentLength())))
                    : Optional.empty();
            case "getcontenttype" -> node instanceof DavDocument doc
                    ? Optional.of(DavPropertyValue.text(doc.contentType()))
                    : Optional.empty();
            case "version-name" -> node instanceof DavDocument doc && doc.versionLabel() != null
                    ? Optional.of(DavPropertyValue.text(doc.versionLabel()))
                    : Optional.empty();
            case "supported-report-set" -> Optional.of(DavPropertyValue.xml(
                    "<D:supported-report><D:report><D:version-tree/></D:report></D:supported-report>"
            ));
            default -> Optional.empty();
        };
    }

    private static DavPropertyName dav(String localName) {
        return new DavPropertyName(DavNamespaces.DAV, localName);
    }
}
