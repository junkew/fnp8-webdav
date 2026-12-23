package nl.ecm.gateway.core.service;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Shared extension-aware MIME type resolver used across all ECM backends.
 *
 * <p>Corrects misleading client headers such as MS Word's {@code text/xml} on binary {@code .docx} uploads,
 * Windows Mini-Redirector's {@code multipart/MSDAVEXTPrefixEncoded}, and rejects spoofed active-content
 * MIME headers (e.g. {@code text/html} on a {@code .pdf} upload).
 */
public final class MimeTypeResolver {

    private static final Pattern VALID_MIME = Pattern.compile("^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$");
    private static final Set<String> ACTIVE_MIME_TYPES = Set.of(
            "text/html",
            "application/xhtml+xml",
            "image/svg+xml",
            "application/javascript",
            "text/javascript",
            "application/ecmascript"
    );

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
            Map.entry("md", "text/markdown"),
            Map.entry("rtf", "application/rtf"),
            Map.entry("xml", "application/xml"),
            Map.entry("json", "application/json"),
            Map.entry("html", "text/html"),
            Map.entry("htm", "text/html"),
            Map.entry("svg", "image/svg+xml"),
            Map.entry("png", "image/png"),
            Map.entry("jpg", "image/jpeg"),
            Map.entry("jpeg", "image/jpeg"),
            Map.entry("gif", "image/gif"),
            Map.entry("bmp", "image/bmp"),
            Map.entry("tif", "image/tiff"),
            Map.entry("tiff", "image/tiff"),
            Map.entry("zip", "application/zip"),
            Map.entry("gz", "application/gzip"),
            Map.entry("7z", "application/x-7z-compressed"),
            Map.entry("eml", "message/rfc822"),
            Map.entry("msg", "application/vnd.ms-outlook")
    );

    private MimeTypeResolver() {
    }

    public static String resolve(String explicitHeader, String fileName) {
        String byExtension = mimeForExtension(fileName);
        if (explicitHeader == null || explicitHeader.isBlank()) {
            return byExtension != null ? byExtension : probeOrOctetStream(fileName);
        }
        String cleanHeader = explicitHeader.replace("\r", "").replace("\n", "").trim();
        int semi = cleanHeader.indexOf(';');
        String mediaType = (semi >= 0 ? cleanHeader.substring(0, semi) : cleanHeader)
                .trim().toLowerCase(Locale.ROOT);
        if (!VALID_MIME.matcher(mediaType).matches()) {
            return byExtension != null ? byExtension : probeOrOctetStream(fileName);
        }
        if (byExtension != null) {
            if (mediaType.equals("text/xml")
                    || mediaType.equals("application/xml")
                    || mediaType.equals("application/octet-stream")
                    || mediaType.contains("msdavextprefixencoded")) {
                return byExtension;
            }
            // Prevent MIME-spoofing XSS (e.g. uploading invoice.pdf with Content-Type: text/html)
            if (ACTIVE_MIME_TYPES.contains(mediaType) && !ACTIVE_MIME_TYPES.contains(byExtension)) {
                return byExtension;
            }
        }
        return cleanHeader;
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
