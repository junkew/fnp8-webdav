package nl.ecm.gateway.protocol.webdav.xml;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.xml.stream.XMLOutputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamWriter;

import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.protocol.webdav.props.DavPropertyValue;
import nl.ecm.gateway.protocol.webdav.props.PropertyResolver.ResolvedProperties;

/**
 * Generates standards-compliant RFC 4918 &amp; RFC 3253 {@code 207 Multi-Status} XML responses
 * using streaming JDK StAX ({@link XMLStreamWriter}) to avoid large intermediate string allocations
 * on wide folder listings.
 */
public final class MultiStatusWriter {

    private static final DateTimeFormatter ISO_8601 = DateTimeFormatter.ISO_INSTANT.withZone(ZoneOffset.UTC);
    private static final XMLOutputFactory XML_OUTPUT_FACTORY = XMLOutputFactory.newFactory();

    private MultiStatusWriter() {
    }

    public record PropfindEntry(DavNode node, ResolvedProperties properties) {
    }

    public static String writePropfind(List<PropfindEntry> entries) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(1024, entries.size() * 512));
        writePropfind(entries, out);
        return out.toString(StandardCharsets.UTF_8);
    }

    public static void writePropfind(List<PropfindEntry> entries, OutputStream out) {
        Map<String, String> nsPrefixes = initBaseNamespaces();
        for (PropfindEntry e : entries) {
            e.properties().found().keySet().forEach(n -> registerNamespace(nsPrefixes, n.namespaceUri()));
            e.properties().notFound().forEach(n -> registerNamespace(nsPrefixes, n.namespaceUri()));
        }

        try (Writer rawWriter = new OutputStreamWriter(out, StandardCharsets.UTF_8)) {
            XMLStreamWriter xw = XML_OUTPUT_FACTORY.createXMLStreamWriter(rawWriter);
            writeMultistatusOpen(xw, nsPrefixes);

            for (PropfindEntry entry : entries) {
                xw.writeCharacters("\n  ");
                xw.writeStartElement("D", "response", DavNamespaces.DAV);

                xw.writeCharacters("\n    ");
                writeTextElement(xw, "D", "href", DavNamespaces.DAV,
                        entry.node().path().toHref(entry.node().isCollection()));

                Map<DavPropertyName, DavPropertyValue> found = entry.properties().found();
                if (!found.isEmpty()) {
                    xw.writeCharacters("\n    ");
                    xw.writeStartElement("D", "propstat", DavNamespaces.DAV);
                    xw.writeCharacters("\n      ");
                    xw.writeStartElement("D", "prop", DavNamespaces.DAV);
                    for (Map.Entry<DavPropertyName, DavPropertyValue> pe : found.entrySet()) {
                        writePropTag(xw, rawWriter, nsPrefixes, pe.getKey(), pe.getValue());
                    }
                    xw.writeCharacters("\n      ");
                    xw.writeEndElement(); // prop
                    xw.writeCharacters("\n      ");
                    writeTextElement(xw, "D", "status", DavNamespaces.DAV, "HTTP/1.1 200 OK");
                    xw.writeCharacters("\n    ");
                    xw.writeEndElement(); // propstat
                }

                List<DavPropertyName> notFound = entry.properties().notFound();
                if (!notFound.isEmpty()) {
                    xw.writeCharacters("\n    ");
                    xw.writeStartElement("D", "propstat", DavNamespaces.DAV);
                    xw.writeCharacters("\n      ");
                    xw.writeStartElement("D", "prop", DavNamespaces.DAV);
                    for (DavPropertyName missing : notFound) {
                        writeEmptyPropTag(xw, nsPrefixes, missing);
                    }
                    xw.writeCharacters("\n      ");
                    xw.writeEndElement(); // prop
                    xw.writeCharacters("\n      ");
                    writeTextElement(xw, "D", "status", DavNamespaces.DAV, "HTTP/1.1 404 Not Found");
                    xw.writeCharacters("\n    ");
                    xw.writeEndElement(); // propstat
                }

                xw.writeCharacters("\n  ");
                xw.writeEndElement(); // response
            }

            xw.writeCharacters("\n");
            xw.writeEndElement(); // multistatus
            xw.writeEndDocument();
            xw.flush();
            xw.close();
        } catch (XMLStreamException | IOException e) {
            throw new IllegalStateException("Failed streaming PROPFIND Multi-Status XML", e);
        }
    }

    public static String writeProppatch(DavPath path, boolean collection, Map<DavPropertyName, Integer> results) {
        Map<String, String> nsPrefixes = initBaseNamespaces();
        results.keySet().forEach(n -> registerNamespace(nsPrefixes, n.namespaceUri()));

        Map<Integer, List<DavPropertyName>> grouped = new LinkedHashMap<>();
        for (Map.Entry<DavPropertyName, Integer> e : results.entrySet()) {
            grouped.computeIfAbsent(e.getValue(), k -> new ArrayList<>()).add(e.getKey());
        }

        ByteArrayOutputStream out = new ByteArrayOutputStream(512);
        try (Writer rawWriter = new OutputStreamWriter(out, StandardCharsets.UTF_8)) {
            XMLStreamWriter xw = XML_OUTPUT_FACTORY.createXMLStreamWriter(rawWriter);
            writeMultistatusOpen(xw, nsPrefixes);
            xw.writeCharacters("\n  ");
            xw.writeStartElement("D", "response", DavNamespaces.DAV);
            xw.writeCharacters("\n    ");
            writeTextElement(xw, "D", "href", DavNamespaces.DAV, path.toHref(collection));

            for (Map.Entry<Integer, List<DavPropertyName>> group : grouped.entrySet()) {
                xw.writeCharacters("\n    ");
                xw.writeStartElement("D", "propstat", DavNamespaces.DAV);
                xw.writeCharacters("\n      ");
                xw.writeStartElement("D", "prop", DavNamespaces.DAV);
                for (DavPropertyName prop : group.getValue()) {
                    writeEmptyPropTag(xw, nsPrefixes, prop);
                }
                xw.writeCharacters("\n      ");
                xw.writeEndElement(); // prop
                xw.writeCharacters("\n      ");
                writeTextElement(xw, "D", "status", DavNamespaces.DAV, "HTTP/1.1 " + statusLine(group.getKey()));
                xw.writeCharacters("\n    ");
                xw.writeEndElement(); // propstat
            }

            xw.writeCharacters("\n  ");
            xw.writeEndElement(); // response
            xw.writeCharacters("\n");
            xw.writeEndElement(); // multistatus
            xw.writeEndDocument();
            xw.flush();
            xw.close();
        } catch (XMLStreamException | IOException e) {
            throw new IllegalStateException("Failed streaming PROPPATCH Multi-Status XML", e);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    public static String writeVersionTree(DavPath documentPath, List<DavVersion> versions) {
        Map<String, String> nsPrefixes = initBaseNamespaces();
        ByteArrayOutputStream out = new ByteArrayOutputStream(Math.max(1024, versions.size() * 384));
        try (Writer rawWriter = new OutputStreamWriter(out, StandardCharsets.UTF_8)) {
            XMLStreamWriter xw = XML_OUTPUT_FACTORY.createXMLStreamWriter(rawWriter);
            writeMultistatusOpen(xw, nsPrefixes);

            for (DavVersion v : versions) {
                String versionHref = documentPath.toHref(false) + "?version=" + v.versionLabel();
                xw.writeCharacters("\n  ");
                xw.writeStartElement("D", "response", DavNamespaces.DAV);
                xw.writeCharacters("\n    ");
                writeTextElement(xw, "D", "href", DavNamespaces.DAV, versionHref);
                xw.writeCharacters("\n    ");
                xw.writeStartElement("D", "propstat", DavNamespaces.DAV);
                xw.writeCharacters("\n      ");
                xw.writeStartElement("D", "prop", DavNamespaces.DAV);

                writeIndentedText(xw, "D", "version-name", DavNamespaces.DAV, v.versionLabel());
                writeIndentedText(xw, "D", "creator-displayname", DavNamespaces.DAV, v.creator());
                writeIndentedText(xw, "D", "creationdate", DavNamespaces.DAV,
                        v.createdAt() != null ? ISO_8601.format(v.createdAt().truncatedTo(ChronoUnit.SECONDS)) : "");
                writeIndentedText(xw, "D", "getcontentlength", DavNamespaces.DAV, String.valueOf(v.contentLength()));
                writeIndentedText(xw, "D", "getcontenttype", DavNamespaces.DAV, v.contentType());
                writeIndentedText(xw, "fn", "VersionId", DavNamespaces.FILENET, v.versionId());
                writeIndentedText(xw, "fn", "MajorVersion", DavNamespaces.FILENET, String.valueOf(v.majorVersion()));
                writeIndentedText(xw, "fn", "MinorVersion", DavNamespaces.FILENET, String.valueOf(v.minorVersion()));
                writeIndentedText(xw, "fn", "IsCurrentVersion", DavNamespaces.FILENET, String.valueOf(v.currentVersion()));
                writeIndentedText(xw, "fn", "IsReservation", DavNamespaces.FILENET, String.valueOf(v.reservation()));

                xw.writeCharacters("\n      ");
                xw.writeEndElement(); // prop
                xw.writeCharacters("\n      ");
                writeTextElement(xw, "D", "status", DavNamespaces.DAV, "HTTP/1.1 200 OK");
                xw.writeCharacters("\n    ");
                xw.writeEndElement(); // propstat
                xw.writeCharacters("\n  ");
                xw.writeEndElement(); // response
            }

            xw.writeCharacters("\n");
            xw.writeEndElement(); // multistatus
            xw.writeEndDocument();
            xw.flush();
            xw.close();
        } catch (XMLStreamException | IOException e) {
            throw new IllegalStateException("Failed streaming REPORT version-tree XML", e);
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    private static Map<String, String> initBaseNamespaces() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put(DavNamespaces.DAV, "D");
        map.put(DavNamespaces.FILENET, "fn");
        map.put(DavNamespaces.WIN32, "Z");
        return map;
    }

    private static void registerNamespace(Map<String, String> map, String uri) {
        if (uri == null || uri.isEmpty() || map.containsKey(uri)) {
            return;
        }
        map.put(uri, "ns" + map.size());
    }

    private static void writeMultistatusOpen(XMLStreamWriter xw, Map<String, String> nsPrefixes) throws XMLStreamException {
        xw.writeStartDocument("UTF-8", "1.0");
        xw.writeCharacters("\n");
        xw.writeStartElement("D", "multistatus", DavNamespaces.DAV);
        for (Map.Entry<String, String> ns : nsPrefixes.entrySet()) {
            xw.writeNamespace(ns.getValue(), ns.getKey());
        }
    }

    private static void writePropTag(
            XMLStreamWriter xw,
            Writer rawWriter,
            Map<String, String> nsPrefixes,
            DavPropertyName name,
            DavPropertyValue value
    ) throws XMLStreamException, IOException {
        String prefix = nsPrefixes.get(name.namespaceUri());
        xw.writeCharacters("\n        ");
        if (value.content().isEmpty()) {
            writeEmptyElement(xw, prefix, name.localName(), name.namespaceUri());
            return;
        }
        if (prefix == null || prefix.isEmpty()) {
            xw.writeStartElement(name.localName());
        } else {
            xw.writeStartElement(prefix, name.localName(), name.namespaceUri());
        }
        if (value.xmlFragment()) {
            // Flush open tag '>' before writing pre-escaped XML child fragment (e.g. <D:collection/>)
            xw.writeCharacters("");
            xw.flush();
            rawWriter.write(value.content());
            rawWriter.flush();
        } else {
            xw.writeCharacters(value.content());
        }
        xw.writeEndElement();
    }

    private static void writeEmptyPropTag(
            XMLStreamWriter xw,
            Map<String, String> nsPrefixes,
            DavPropertyName name
    ) throws XMLStreamException {
        String prefix = nsPrefixes.get(name.namespaceUri());
        xw.writeCharacters("\n        ");
        writeEmptyElement(xw, prefix, name.localName(), name.namespaceUri());
    }

    private static void writeEmptyElement(
            XMLStreamWriter xw,
            String prefix,
            String localName,
            String namespaceUri
    ) throws XMLStreamException {
        if (prefix == null || prefix.isEmpty()) {
            xw.writeEmptyElement(localName);
        } else {
            xw.writeEmptyElement(prefix, localName, namespaceUri);
        }
    }

    private static void writeIndentedText(
            XMLStreamWriter xw,
            String prefix,
            String localName,
            String namespaceUri,
            String text
    ) throws XMLStreamException {
        xw.writeCharacters("\n        ");
        writeTextElement(xw, prefix, localName, namespaceUri, text);
    }

    private static void writeTextElement(
            XMLStreamWriter xw,
            String prefix,
            String localName,
            String namespaceUri,
            String text
    ) throws XMLStreamException {
        xw.writeStartElement(prefix, localName, namespaceUri);
        if (text != null && !text.isEmpty()) {
            xw.writeCharacters(text);
        }
        xw.writeEndElement();
    }

    private static String statusLine(int code) {
        return switch (code) {
            case 200 -> "200 OK";
            case 403 -> "403 Forbidden";
            case 404 -> "404 Not Found";
            case 409 -> "409 Conflict";
            case 424 -> "424 Failed Dependency";
            default -> code + " Error";
        };
    }
}
