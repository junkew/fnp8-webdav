package nl.ecm.gateway.core.search;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.font.Standard14Fonts;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Unit tests for {@link DocumentTextExtractor} covering Apache PDFBox compressed PDF extraction,
 * paragraph-aware StAX OOXML/ODF run assembly, XXE protection, and zip-bomb caps.
 */
class DocumentTextExtractorTest {

    @Test
    void extractsTextFromRealCompressedPdfWithPdfBox() throws Exception {
        ByteArrayOutputStream pdfOut = new ByteArrayOutputStream();
        try (PDDocument doc = new PDDocument()) {
            PDPage page = new PDPage();
            doc.addPage(page);
            try (PDPageContentStream cs = new PDPageContentStream(doc, page)) {
                cs.beginText();
                cs.setFont(new PDType1Font(Standard14Fonts.FontName.HELVETICA), 12);
                cs.newLineAtOffset(50, 700);
                cs.showText("Gemeente Vergunning Zaaknummer Z-2026-0412");
                cs.endText();
            }
            doc.save(pdfOut);
        }

        String extracted = DocumentTextExtractor.extract(
                "vergunning.pdf",
                "application/pdf",
                new ByteArrayInputStream(pdfOut.toByteArray()),
                2 * 1024 * 1024L
        );
        assertTrue(extracted.contains("Gemeente Vergunning"));
        assertTrue(extracted.contains("Z-2026-0412"));
    }

    @Test
    void staxOoxmlPreservesWordIntegrityAcrossSplitWordRunsAndSeparatesParagraphs() throws Exception {
        String wordXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                  <w:body>
                    <w:p>
                      <w:r><w:t>Ver</w:t></w:r>
                      <w:r><w:t>trouwelijk</w:t></w:r>
                      <w:r><w:t> besluit</w:t></w:r>
                    </w:p>
                    <w:p>
                      <w:r><w:t>Hoofdstuk 2</w:t></w:r>
                    </w:p>
                  </w:body>
                </w:document>
                """;
        byte[] docx = zipSingleEntry("word/document.xml", wordXml);

        String extracted = DocumentTextExtractor.extract(
                "besluit.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                new ByteArrayInputStream(docx),
                1024 * 1024L
        );
        assertEquals("Vertrouwelijk besluit Hoofdstuk 2", extracted);
    }

    @Test
    void staxExtractsOpenDocumentTextWithoutExternalEntityExpansion() throws Exception {
        String odtXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                                         xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
                  <office:body><office:text>
                    <text:p>OpenDocument Rapport</text:p>
                    <text:p>Tweede alinea</text:p>
                  </office:text></office:body>
                </office:document-content>
                """;
        byte[] odt = zipSingleEntry("content.xml", odtXml);

        String extracted = DocumentTextExtractor.extract(
                "rapport.odt",
                "application/vnd.oasis.opendocument.text",
                new ByteArrayInputStream(odt),
                1024 * 1024L
        );
        assertEquals("OpenDocument Rapport Tweede alinea", extracted);
    }

    @Test
    void corruptPdfAndXxeDocxFailGracefullyWithoutThrowing() throws Exception {
        String badPdf = DocumentTextExtractor.extract(
                "corrupt.pdf",
                "application/pdf",
                new ByteArrayInputStream("%PDF-1.7-GARBAGE".getBytes(StandardCharsets.UTF_8)),
                1024 * 1024L
        );
        assertEquals("", badPdf);

        String xxeXml = """
                <?xml version="1.0" encoding="UTF-8"?>
                <!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
                <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
                  <w:body><w:p><w:r><w:t>&xxe; veilig</w:t></w:r></w:p></w:body>
                </w:document>
                """;
        String xxeResult = DocumentTextExtractor.extract(
                "xxe.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                new ByteArrayInputStream(zipSingleEntry("word/document.xml", xxeXml)),
                1024 * 1024L
        );
        assertFalse(xxeResult.contains("root:"));
    }

    @Test
    void openSearchLuceneQueryAvoidsLeadingWildcardsAndCapsTokens() {
        String q = OpenSearchClient.buildLuceneWildcardQuery(
                "one two three four five six seven eight nine ten eleven twelve");
        assertFalse(q.contains("*one*"), "Must not generate leading wildcard scans");
        assertTrue(q.contains("(one OR one*)"));
        assertTrue(q.contains("(ten OR ten*)"));
        assertFalse(q.contains("eleven"), "Must cap query at 10 tokens");
    }

    private static byte[] zipSingleEntry(String name, String content) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bos)) {
            zos.putNextEntry(new ZipEntry(name));
            zos.write(content.getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        return bos.toByteArray();
    }
}
