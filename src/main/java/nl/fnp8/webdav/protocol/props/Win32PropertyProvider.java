package nl.fnp8.webdav.protocol.props;

import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.http.DavContext;
import nl.fnp8.webdav.protocol.xml.DavNamespaces;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.DavPropertyName;

/**
 * MS-WDVME Microsoft Windows Explorer / Office property provider ({@code urn:schemas-microsoft-com:}).
 */
@ApplicationScoped
public class Win32PropertyProvider implements PropertyProvider {

    @Inject
    WebDavConfig config;

    @Override
    public Set<DavPropertyName> allPropNames(DavNode node) {
        if (!config.msWdvmeEnabled()) {
            return Set.of();
        }
        return Set.of(
                win32("Win32CreationTime"),
                win32("Win32LastModifiedTime"),
                win32("Win32LastAccessTime"),
                win32("Win32FileAttributes")
        );
    }

    @Override
    public Optional<DavPropertyValue> read(DavNode node, DavPropertyName name) {
        if (!config.msWdvmeEnabled() || !DavNamespaces.WIN32.equals(name.namespaceUri())) {
            return Optional.empty();
        }
        return switch (name.localName()) {
            case "Win32CreationTime" -> Optional.of(DavPropertyValue.text(DavContext.formatHttpDate(node.createdAt())));
            case "Win32LastModifiedTime", "Win32LastAccessTime" ->
                    Optional.of(DavPropertyValue.text(DavContext.formatHttpDate(node.lastModifiedAt())));
            case "Win32FileAttributes" -> Optional.of(DavPropertyValue.text(
                    node.isCollection() ? "00000010" : "00000020" // DIRECTORY vs ARCHIVE
            ));
            default -> Optional.empty();
        };
    }

    private static DavPropertyName win32(String localName) {
        return new DavPropertyName(DavNamespaces.WIN32, localName);
    }
}
