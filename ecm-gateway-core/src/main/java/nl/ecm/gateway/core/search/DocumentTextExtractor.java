package nl.ecm.gateway.core.search;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Lightweight, zero-dependency full-text extractor for OpenSearch indexing.
 *
 * <p>Extracts clean UTF-8 text from plain text, Markdown, JSON, XML, HTML, MDTO sidecars,
 * Microsoft Office OOXML containers ({@code .docx}, {@code .xlsx}, {@code .pptx}), and
 * uncompressed PDF text operators without pulling in heavy external parser suites.
 */
public final class DocumentTextExtractor {

    private static final int MAX_EXTRACTED_CHARS = 100_000;
    private static final int MAX_ZIP_ENTRIES = 200;
    private static final long MAX_ZIP_ENTRY_BYTES = 2 * 1024 * 1024L;
    private static final long MAX_TOTAL_DECOMPRESSED_BYTES = 10 * 1024 * 1024L;
    private static final Pattern XML_TAG = Pattern.compile("<[^>]+>");
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");
    private static final Pattern PDF_TEXT_LITERAL = Pattern.compile("\\(([^()\\\\]{3,200})\\)\\s*Tj");

    private DocumentTextExtractor() {
    }

    public static String extract(String fileName, String contentType, InputStream in, long maxBytes) {
        if (in == null) {
            return "";
        }
        String lowerName = fileName == null ? "" : fileName.toLowerCase(Locale.ROOT);
        String lowerMime = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);

        try {
            byte[] data = readCapped(in, Math.max(1024L, maxBytes));
            if (data.length == 0) {
                return "";
            }
            if (isOoxml(lowerName, lowerMime)) {
                return truncate(extractOoxmlText(data));
            }
            if (isPlainTextLike(lowerName, lowerMime)) {
                String raw = new String(data, StandardCharsets.UTF_8);
                if (lowerName.endsWith(".xml") || lowerName.endsWith(".html") || lowerName.endsWith(".htm")
                        || lowerMime.contains("xml") || lowerMime.contains("html")) {
                    raw = stripXmlTags(raw);
                }
                return truncate(normalizeWhitespace(raw));
            }
            if (lowerName.endsWith(".pdf") || lowerMime.contains("application/pdf")) {
                return truncate(extractSimplePdfText(data));
            }
            return "";
        } catch (Exception e) {
            return "";
        }
    }

    private static boolean isOoxml(String name, String mime) {
        return name.endsWith(".docx") || name.endsWith(".xlsx") || name.endsWith(".pptx")
                || mime.contains("officedocument.wordprocessingml")
                || mime.contains("officedocument.spreadsheetml")
                || mime.contains("officedocument.presentationml");
    }

    private static boolean isPlainTextLike(String name, String mime) {
        return name.endsWith(".txt") || name.endsWith(".md") || name.endsWith(".json")
                || name.endsWith(".xml") || name.endsWith(".csv") || name.endsWith(".html")
                || name.endsWith(".htm") || name.endsWith(".mdto") || name.endsWith(".ldif")
                || mime.startsWith("text/")
                || mime.contains("application/json")
                || mime.contains("application/xml");
    }

    private static String extractOoxmlText(byte[] zipBytes) throws IOException {
        StringBuilder out = new StringBuilder();
        int entryCount = 0;
        long totalDecompressed = 0L;
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null && out.length() < MAX_EXTRACTED_CHARS) {
                if (++entryCount > MAX_ZIP_ENTRIES) {
                    break;
                }
                if (entry.isDirectory()) {
                    continue;
                }
                String entryName = entry.getName().toLowerCase(Locale.ROOT);
                boolean interesting = entryName.equals("word/document.xml")
                        || entryName.equals("word/header1.xml")
                        || entryName.equals("word/footer1.xml")
                        || entryName.equals("xl/sharedstrings.xml")
                        || (entryName.startsWith("ppt/slides/slide") && entryName.endsWith(".xml"))
                        || entryName.equals("docprops/core.xml");
                if (!interesting) {
                    continue;
                }
                long remainingArchiveBudget = MAX_TOTAL_DECOMPRESSED_BYTES - totalDecompressed;
                if (remainingArchiveBudget <= 0) {
                    break;
                }
                long cap = Math.min(MAX_ZIP_ENTRY_BYTES, remainingArchiveBudget);
                byte[] xmlBytes = readCapped(zis, cap);
                totalDecompressed += xmlBytes.length;
                String text = stripXmlTags(new String(xmlBytes, StandardCharsets.UTF_8));
                if (!text.isEmpty()) {
                    if (out.length() > 0) {
                        out.append(' ');
                    }
                    out.append(text);
                }
            }
        }
        return normalizeWhitespace(out.toString());
    }

    private static String extractSimplePdfText(byte[] pdfBytes) {
        // Lightweight fallback for uncompressed PDF text operators; skips binary streams safely
        String latin = new String(pdfBytes, StandardCharsets.ISO_8859_1);
        StringBuilder sb = new StringBuilder();
        Matcher m = PDF_TEXT_LITERAL.matcher(latin);
        while (m.find() && sb.length() < MAX_EXTRACTED_CHARS) {
            String snippet = m.group(1).trim();
            if (isMostlyPrintable(snippet)) {
                if (sb.length() > 0) {
                    sb.append(' ');
                }
                sb.append(snippet);
            }
        }
        return normalizeWhitespace(sb.toString());
    }

    private static boolean isMostlyPrintable(String s) {
        int printable = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c >= 32 && c <= 126) || (c >= 160 && c <= 255)) {
                printable++;
            }
        }
        return s.length() > 0 && (printable * 100 / s.length()) >= 85;
    }

    private static String stripXmlTags(String xml) {
        String noTags = XML_TAG.matcher(xml).replaceAll(" ");
        return noTags.replace("&amp;", "&")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&apos;", "'");
    }

    private static String normalizeWhitespace(String text) {
        return WHITESPACE.matcher(text).replaceAll(" ").trim();
    }

    private static String truncate(String text) {
        if (text == null) {
            return "";
        }
        return text.length() <= MAX_EXTRACTED_CHARS ? text : text.substring(0, MAX_EXTRACTED_CHARS);
    }

    private static byte[] readCapped(InputStream in, long maxBytes) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16 * 1024];
        long remaining = maxBytes;
        while (remaining > 0) {
            int toRead = (int) Math.min(buf.length, remaining);
            int read = in.read(buf, 0, toRead);
            if (read == -1) {
                break;
            }
            bos.write(buf, 0, read);
            remaining -= read;
        }
        return bos.toByteArray();
    }
}
