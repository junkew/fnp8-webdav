package nl.ecm.gateway.core.port;

import java.util.Optional;

import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Specification / Policy Port deciding whether files or subfolders may be created inside a given
 * ECM folder based on folder metadata/attributes, and optionally synthesizing a virtual read-only
 * info file explaining active restrictions for desktop WebDAV clients (Windows Explorer).
 */
public interface NodeWritePolicy {

    record WriteDecision(boolean allowed, String reason, String preconditionElement) {
        public static WriteDecision allow() {
            return new WriteDecision(true, null, null);
        }

        public static WriteDecision deny(String reason, String preconditionElement) {
            return new WriteDecision(false, reason, preconditionElement);
        }
    }

    default WriteDecision checkCreateFile(
            GatewayPrincipal principal,
            DavCollection parentFolder,
            DavPath targetFile,
            String contentType
    ) {
        return WriteDecision.allow();
    }

    default WriteDecision checkCreateFolder(
            GatewayPrincipal principal,
            DavCollection parentFolder,
            DavPath targetFolder
    ) {
        return WriteDecision.allow();
    }

    default boolean isVirtualInfoFile(DavPath path) {
        return false;
    }

    /**
     * Whether a synthesized virtual file should appear in directory listings ({@code PROPFIND Depth: 1}
     * and {@code /wopi/ui}). System customization files like {@code desktop.ini} return {@code false}
     * so Windows Explorer can fetch them directly without cluttering user-visible listings.
     */
    default boolean includeInDirectoryListing() {
        return true;
    }

    default Optional<DavDocument> synthesizeVirtualInfoFile(GatewayPrincipal principal, DavCollection folder) {
        return Optional.empty();
    }

    default Optional<DavContentStream> openVirtualInfoFile(
            GatewayPrincipal principal,
            DavCollection folder,
            DavPath filePath
    ) {
        return Optional.empty();
    }
}
