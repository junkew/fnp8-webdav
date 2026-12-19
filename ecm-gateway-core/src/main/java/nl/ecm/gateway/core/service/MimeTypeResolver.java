package nl.ecm.gateway.core.service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;

/**
 * Shared extension-aware MIME type resolver used across all ECM backends.
 *
 * <p>Corrects misleading client headers such as MS Word's {@code text/xml} on binary {@code .docx} uploads
 * and Windows Mini-Redirector's {@code multipart/MSDAVEXTPrefixEncoded}.
 */
public final class MimeTypeResolver {

    private static final Map<String, String> EXTENSION_MAP = Map.ofEntries(
            Map.entry("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            Map.entry("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            Map.entry("pptx", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
            Map.entry("doc", "application/msword"),
            Map.entry("xls", "application/vnd.ms-excel"),
            Map.entry("ppt", "application/vnd.ms-powerpoint"),
            Map.entry("odt", "application/vnd.oasis.opendocument.text"),
            Map.entry("ods", "application/vnd.oasis.opendocument.spreadsheet"),
            Map.entry("odp", "application/vnd.oasis.opendocument.presentation"),
            Map.entry("pdf", "application/pdf"),
            Map.entry("txt", "text/plain"),
            Map.entry("csv", "text/csv"),
            Map.entry("rtf", "application/rtf"),
            Map.entry("png", "image/png"),
            Map.entry("jpg", "image/jpeg"),
            Map.entry("jpeg", "image/jpeg"),
            Map.entry("gif", "image/gif"),
            Map.entry("bmp", "image/bmp"),
            Map.entry("zip", "application/zip")
    );

    private MimeTypeResolver() {
    }

    public static String resolve(String explicitHeader, String fileName) {
        String byExtension = mimeForExtension(fileName);
        if (explicitHeader == null || explicitHeader.isBlank()) {
            return byExtension != null ? byExtension : probeOrOctetStream(fileName);
        }
        String normalizedHeader = explicitHeader.toLowerCase(Locale.ROOT).trim();
        if (byExtension != null && (normalizedHeader.startsWith("text/xml")
                || normalizedHeader.startsWith("application/xml")
                || normalizedHeader.startsWith("application/octet-stream")
                || normalizedHeader.contains("msdavextprefixencoded"))) {
            return byExtension;
        }
        return explicitHeader;
    }

    public static String mimeForExtension(String fileName) {
        if (fileName == null) {
            return null;
        }
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return null;
        }
        return EXTENSION_MAP.get(fileName.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    private static String probeOrOctetStream(String fileName) {
        if (fileName != null && !fileName.isBlank()) {
            try {
                String probed = Files.probeContentType(Path.of(fileName));
                if (probed != null && !probed.isBlank()) {
                    return probed;
                }
            } catch (Exception ignore) {
            }
        }
        return "application/octet-stream";
    }
}
