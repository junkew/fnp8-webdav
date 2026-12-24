package nl.ecm.gateway.core.search;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

import org.apache.pdfbox.Loader;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Bounded, enterprise-safe full-text extractor for OpenSearch indexing.
 *
 * <ul>
 *   <li><strong>PDF:</strong> Apache PDFBox 3.x (handles compressed {@code FlateDecode} streams,
 *       Unicode CMaps, and multi-page layouts with strict page/character caps).</li>
 *   <li><strong>Office OOXML &amp; ODF:</strong> XXE-hardened JDK StAX streaming parser on
 *       {@code .docx}, {@code .xlsx}, {@code .pptx}, {@code .odt}, {@code .ods}, {@code .odp}
 *       with zip-bomb entry/byte caps and paragraph-aware run assembly (no word-splitting across
 *       Word {@code <w:t>} runs).</li>
 *   <li><strong>Text/Markup:</strong> UTF-8 text, Markdown, CSV, JSON, XML, HTML, MDTO.</li>
 *   <li><strong>Optional External Tika Sidecar:</strong> When {@code tikaUrl} is configured,
 *       exotic legacy binary formats ({@code .doc}, {@code .xls}, {@code .ppt}, {@code .msg},
 *       {@code .rtf}) can be delegated over HTTP to an isolated Apache Tika Server container
 *       without bloating or exposing the online gateway JVM.</li>
 * </ul>
 */
public final class DocumentTextExtractor {

    private static final Logger LOG = LoggerFactory.getLogger(DocumentTextExtractor.class);

    private static final int MAX_EXTRACTED_CHARS = 100_000;
    private static final int MAX_PDF_PAGES = 200;
    private static final int MAX_ZIP_ENTRIES = 200;
    private static final long MAX_ZIP_ENTRY_BYTES = 2 * 1024 * 1024L;
    private static final long MAX_TOTAL_DECOMPRESSED_BYTES = 10 * 1024 * 1024L;
    private static final Pattern XML_TAG = Pattern.compile("<[^>]+>");
    private static final Pattern WHITESPACE = Pattern.compile("\\s+");
    private static volatile HttpClient tikaClient;

    private DocumentTextExtractor() {
    }

    public static String extract(String fileName, String contentType, InputStream in, long maxBytes) {
        return extract(fileName, contentType, in, maxBytes, null);
    }

    public static String extract(
            String fileName,
            String contentType,
            InputStream in,
            long maxBytes,
            String optionalTikaServerUrl
    ) {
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
                return truncate(extractOoxmlTextStax(data));
            }
            if (isOdf(lowerName, lowerMime)) {
                return truncate(extractOdfTextStax(data));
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
                return truncate(extractPdfTextWithPdfBox(data));
            }
            if (optionalTikaServerUrl != null && !optionalTikaServerUrl.isBlank()
                    && isLegacyBinaryForTika(lowerName, lowerMime)) {
                return truncate(extractViaRemoteTika(optionalTikaServerUrl, data, lowerMime));
            }
            return "";
        } catch (Exception e) {
            LOG.debug("Document text extraction failed for '{}': {}", fileName, e.getMessage());
            return "";
        }
    }

    private static boolean isOoxml(String name, String mime) {
        return name.endsWith(".docx") || name.endsWith(".xlsx") || name.endsWith(".pptx")
                || mime.contains("officedocument.wordprocessingml")
                || mime.contains("officedocument.spreadsheetml")
                || mime.contains("officedocument.presentationml");
    }

    private static boolean isOdf(String name, String mime) {
        return name.endsWith(".odt") || name.endsWith(".ods") || name.endsWith(".odp")
                || mime.contains("opendocument.text")
                || mime.contains("opendocument.spreadsheet")
                || mime.contains("opendocument.presentation");
    }

    private static boolean isPlainTextLike(String name, String mime) {
        return name.endsWith(".txt") || name.endsWith(".md") || name.endsWith(".json")
                || name.endsWith(".xml") || name.endsWith(".csv") || name.endsWith(".html")
                || name.endsWith(".htm") || name.endsWith(".mdto") || name.endsWith(".ldif")
                || mime.startsWith("text/")
                || mime.contains("application/json")
                || mime.contains("application/xml");
    }

    private static boolean isLegacyBinaryForTika(String name, String mime) {
        return name.endsWith(".doc") || name.endsWith(".xls") || name.endsWith(".ppt")
                || name.endsWith(".rtf") || name.endsWith(".msg") || name.endsWith(".eml")
                || mime.contains("msword") || mime.contains("ms-excel")
                || mime.contains("ms-powerpoint") || mime.contains("application/rtf")
                || mime.contains("vnd.ms-outlook") || mime.contains("message/rfc822");
    }

    private static String extractPdfTextWithPdfBox(byte[] pdfBytes) {
        try (PDDocument document = Loader.loadPDF(pdfBytes)) {
            if (document.isEncrypted()) {
                return "";
            }
            int totalPages = document.getNumberOfPages();
            if (totalPages <= 0) {
                return "";
            }
            PDFTextStripper stripper = new PDFTextStripper();
            stripper.setSortByPosition(true);
            stripper.setStartPage(1);
            stripper.setEndPage(Math.min(totalPages, MAX_PDF_PAGES));
            String text = stripper.getText(document);
            return normalizeWhitespace(text == null ? "" : text);
        } catch (Exception e) {
            LOG.debug("PDFBox extraction skipped/failed: {}", e.getMessage());
            return "";
        }
    }

    private static String extractOoxmlTextStax(byte[] zipBytes) throws IOException {
        StringBuilder out = new StringBuilder();
        int entryCount = 0;
        long totalDecompressed = 0L;
        XMLInputFactory factory = createSecureStaxFactory();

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
                        || entryName.startsWith("word/header") && entryName.endsWith(".xml")
                        || entryName.startsWith("word/footer") && entryName.endsWith(".xml")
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

                String text = extractXmlRunsWithStax(factory, xmlBytes);
                if (!text.isEmpty()) {
                    if (!out.isEmpty()) {
                        out.append(' ');
                    }
                    out.append(text);
                }
            }
        }
        return normalizeWhitespace(out.toString());
    }

    private static String extractOdfTextStax(byte[] zipBytes) throws IOException {
        StringBuilder out = new StringBuilder();
        int entryCount = 0;
        long totalDecompressed = 0L;
        XMLInputFactory factory = createSecureStaxFactory();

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
                if (!entryName.equals("content.xml") && !entryName.equals("meta.xml")) {
                    continue;
                }
                long remainingArchiveBudget = MAX_TOTAL_DECOMPRESSED_BYTES - totalDecompressed;
                if (remainingArchiveBudget <= 0) {
                    break;
                }
                long cap = Math.min(MAX_ZIP_ENTRY_BYTES, remainingArchiveBudget);
                byte[] xmlBytes = readCapped(zis, cap);
                totalDecompressed += xmlBytes.length;

                String text = extractXmlRunsWithStax(factory, xmlBytes);
                if (!text.isEmpty()) {
                    if (!out.isEmpty()) {
                        out.append(' ');
                    }
                    out.append(text);
                }
            }
        }
        return normalizeWhitespace(out.toString());
    }

    /**
     * Paragraph-aware StAX XML text extractor: captures text inside actual text elements (such as
     * OOXML {@code <w:t>}, {@code <a:t>}, {@code <t>} and ODF {@code <text:p>}/{@code <text:span>}),
     * ignoring formatting indentation between {@code </w:r>} and {@code <w:r>} tags so split Word
     * runs reassemble cleanly without splitting words, while inserting spaces on block boundaries.
     */
    private static String extractXmlRunsWithStax(XMLInputFactory factory, byte[] xmlBytes) {
        StringBuilder sb = new StringBuilder();
        try {
            XMLStreamReader reader = factory.createXMLStreamReader(new ByteArrayInputStream(xmlBytes), "UTF-8");
            int textTagDepth = 0;
            try {
                while (reader.hasNext() && sb.length() < MAX_EXTRACTED_CHARS) {
                    int event = reader.next();
                    if (event == XMLStreamConstants.START_ELEMENT) {
                        String local = reader.getLocalName();
                        if ("t".equals(local) || "p".equals(local) || "h".equals(local) || "span".equals(local)
                                || "title".equals(local) || "subject".equals(local)
                                || "description".equals(local) || "keywords".equals(local) || "keyword".equals(local)) {
                            if ("t".equals(local) || "span".equals(local) || "title".equals(local)
                                    || "subject".equals(local) || "description".equals(local)
                                    || "keywords".equals(local) || "keyword".equals(local)
                                    || "urn:oasis:names:tc:opendocument:xmlns:text:1.0".equals(reader.getNamespaceURI())) {
                                textTagDepth++;
                            }
                        } else if ("tab".equals(local) || "br".equals(local) || "cr".equals(local) || "s".equals(local)) {
                            appendSpaceIfNeeded(sb);
                        }
                    } else if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA) {
                        if (textTagDepth > 0) {
                            sb.append(reader.getText());
                        }
                    } else if (event == XMLStreamConstants.END_ELEMENT) {
                        String local = reader.getLocalName();
                        if ("t".equals(local) || "span".equals(local) || "title".equals(local)
                                || "subject".equals(local) || "description".equals(local)
                                || "keywords".equals(local) || "keyword".equals(local)
                                || (("p".equals(local) || "h".equals(local))
                                        && "urn:oasis:names:tc:opendocument:xmlns:text:1.0".equals(reader.getNamespaceURI()))) {
                            textTagDepth = Math.max(0, textTagDepth - 1);
                        }
                        if ("p".equals(local) || "tc".equals(local) || "tr".equals(local)
                                || "si".equals(local) || "h".equals(local)
                                || "title".equals(local) || "subject".equals(local)
                                || "description".equals(local) || "keywords".equals(local)
                                || "table-cell".equals(local) || "table-row".equals(local)) {
                            appendSpaceIfNeeded(sb);
                        }
                    }
                }
            } finally {
                reader.close();
            }
        } catch (XMLStreamException | RuntimeException e) {
            return stripXmlTags(new String(xmlBytes, StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    private static void appendSpaceIfNeeded(StringBuilder sb) {
        if (!sb.isEmpty() && !Character.isWhitespace(sb.charAt(sb.length() - 1))) {
            sb.append(' ');
        }
    }

    private static XMLInputFactory createSecureStaxFactory() {
        XMLInputFactory factory = XMLInputFactory.newFactory();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, Boolean.FALSE);
        factory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, Boolean.FALSE);
        try {
            factory.setProperty(XMLInputFactory.IS_REPLACING_ENTITY_REFERENCES, Boolean.FALSE);
        } catch (IllegalArgumentException ignored) {
        }
        return factory;
    }

    private static String extractViaRemoteTika(String baseUrl, byte[] data, String contentType) {
        try {
            String normalized = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
            HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(normalized + "/tika"))
                    .timeout(Duration.ofSeconds(15))
                    .header("Accept", "text/plain; charset=utf-8")
                    .PUT(HttpRequest.BodyPublishers.ofByteArray(data));
            if (contentType != null && !contentType.isBlank()) {
                req.header("Content-Type", contentType);
            }
            HttpResponse<String> resp = getTikaClient().send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() == 200 && resp.body() != null) {
                return normalizeWhitespace(resp.body());
            }
        } catch (Exception e) {
            LOG.debug("Remote Tika sidecar extraction failed: {}", e.getMessage());
        }
        return "";
    }

    private static HttpClient getTikaClient() {
        HttpClient existing = tikaClient;
        if (existing != null) {
            return existing;
        }
        HttpClient created = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        tikaClient = created;
        return created;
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
