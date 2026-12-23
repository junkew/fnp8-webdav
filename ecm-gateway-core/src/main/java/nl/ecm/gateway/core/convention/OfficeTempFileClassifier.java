package nl.ecm.gateway.core.convention;

import java.util.Locale;
import java.util.regex.Pattern;

import nl.ecm.gateway.core.domain.DavPath;

/**
 * Classifies Microsoft Office, LibreOffice Desktop, and partial-transfer temporary/lock files
 * submitted over WebDAV (e.g. Windows {@code Microsoft-WebDAV-MiniRedir} on a mapped {@code Z:} drive).
 *
 * <ul>
 *   <li><strong>Lock / owner files</strong> ({@code ~$Document.docx}, {@code .~lock.Doc.docx#}):
 *       never stored in FileNet CPE or indexed in OpenSearch; served from short-TTL staging so Office
 *       lock/owner probes succeed cleanly.</li>
 *   <li><strong>Safe-Save atomic-replace temp files</strong> ({@code 5C9D8481.tmp}, {@code ~WRL0001.tmp},
 *       {@code ~WRD0001.tmp}, Excel 8-hex {@code 7B4E2100}, {@code *.filepart}): staged ephemerally and
 *       converted on {@code MOVE temp -> realDoc} into a true ECM version check-in so the FileNet
 *       {@code VersionSeries}, GUID, metadata, and {@code SecurityFolder} are 100% preserved.</li>
 * </ul>
 */
public final class OfficeTempFileClassifier {

    /**
     * Excel writes atomic Safe-Save temp files as 8 uppercase hex characters with no extension
     * (e.g. {@code 7B4E2100} or {@code 5C9D8481}). Require at least one hex letter ({@code A-F})
     * so legitimate 8-digit enterprise dates or case numbers ({@code 20260401}, {@code 12345678})
     * are never hijacked as ephemeral temp files.
     */
    private static final Pattern EXCEL_EIGHT_HEX = Pattern.compile("^(?=.*[A-F])[0-9A-F]{8}$");

    private OfficeTempFileClassifier() {
    }

    public static boolean isOfficeLockFile(DavPath path) {
        if (path == null || path.isRoot()) {
            return false;
        }
        return isOfficeLockFileName(path.name());
    }

    public static boolean isOfficeLockFileName(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        String trimmed = name.trim();
        // MS Word / Excel / PowerPoint owner lock file: ~$Document.docx
        if (trimmed.startsWith("~$")) {
            return true;
        }
        // LibreOffice / OpenOffice Desktop lock file: .~lock.Document.docx#
        if (trimmed.startsWith(".~lock.") && trimmed.endsWith("#")) {
            return true;
        }
        return false;
    }

    public static boolean isOfficeSafeSaveTempFile(DavPath path) {
        if (path == null || path.isRoot()) {
            return false;
        }
        return isOfficeSafeSaveTempFileName(path.name());
    }

    public static boolean isOfficeSafeSaveTempFileName(String name) {
        if (name == null || name.isBlank()) {
            return false;
        }
        String trimmed = name.trim();
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".tmp")
                || lower.endsWith(".filepart")
                || lower.endsWith(".crdownload")
                || lower.endsWith(".part")) {
            return true;
        }
        if (lower.startsWith("~wrl") || lower.startsWith("~wrd") || lower.startsWith("~ppt")) {
            return true;
        }
        return EXCEL_EIGHT_HEX.matcher(trimmed).matches();
    }

    public static boolean isOfficeTempOrLockFile(DavPath path) {
        return isOfficeLockFile(path) || isOfficeSafeSaveTempFile(path);
    }

    public static boolean isOfficeTempOrLockFileName(String name) {
        return isOfficeLockFileName(name) || isOfficeSafeSaveTempFileName(name);
    }
}
