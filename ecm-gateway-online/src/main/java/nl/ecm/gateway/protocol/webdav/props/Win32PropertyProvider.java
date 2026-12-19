package nl.ecm.gateway.protocol.webdav.props;

import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.visibility.WindowsDesktopIniPolicy;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.xml.DavNamespaces;

/**
 * MS-WDVME Microsoft Windows Explorer / Office property provider ({@code urn:schemas-microsoft-com:}).
 */
@ApplicationScoped
public class Win32PropertyProvider implements PropertyProvider {

    @Inject
    GatewayConfig config;

    @Override
    public Set<DavPropertyName> allPropNames(DavNode node) {
        if (!config.webdav().msWdvmeEnabled()) {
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
        if (!config.webdav().msWdvmeEnabled() || !DavNamespaces.WIN32.equals(name.namespaceUri())) {
            return Optional.empty();
        }
        return switch (name.localName()) {
            case "Win32CreationTime" -> Optional.of(DavPropertyValue.text(DavContext.formatHttpDate(node.createdAt())));
            case "Win32LastModifiedTime", "Win32LastAccessTime" ->
                    Optional.of(DavPropertyValue.text(DavContext.formatHttpDate(node.lastModifiedAt())));
            case "Win32FileAttributes" -> Optional.of(DavPropertyValue.text(
                    resolveWin32Attributes(node)
            ));
            default -> Optional.empty();
        };
    }

    private static String resolveWin32Attributes(DavNode node) {
        if (node.isCollection()) {
            // 0x11 (DIRECTORY | READONLY) signals Windows Explorer to load desktop.ini for custom folder icon & InfoTip
            return WindowsDesktopIniPolicy.hasDesktopIni(node) ? "00000011" : "00000010";
        }
        if (node.customProperties() != null) {
            if ("true".equalsIgnoreCase(node.customProperties().get(FolderWritePolicy.PROP_INTERNAL_HIDDEN_SYSTEM))) {
                return "00000026"; // FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM (desktop.ini)
            }
            if ("true".equalsIgnoreCase(node.customProperties().get(FolderWritePolicy.PROP_INTERNAL_READONLY))) {
                return "00000021"; // FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_READONLY (_LEESMIJ_*.txt)
            }
        }
        return "00000020"; // FILE_ATTRIBUTE_ARCHIVE
    }

    private static DavPropertyName win32(String localName) {
        return new DavPropertyName(DavNamespaces.WIN32, localName);
    }
}
