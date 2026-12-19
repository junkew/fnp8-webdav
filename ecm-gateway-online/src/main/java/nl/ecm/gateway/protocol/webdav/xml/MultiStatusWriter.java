package nl.ecm.gateway.protocol.webdav.xml;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import nl.ecm.gateway.protocol.webdav.props.DavPropertyValue;
import nl.ecm.gateway.protocol.webdav.props.PropertyResolver.ResolvedProperties;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavVersion;

/**
 * Generates standards-compliant RFC 4918 & RFC 3253 {@code 207 Multi-Status} XML responses.
 */
public final class MultiStatusWriter {

    private static final DateTimeFormatter ISO_8601 = DateTimeFormatter.ISO_INSTANT.withZone(ZoneOffset.UTC);

    private MultiStatusWriter() {
    }

    public record PropfindEntry(DavNode node, ResolvedProperties properties) {
    }

    public static String writePropfind(List<PropfindEntry> entries) {
        Map<String, String> nsPrefixes = initBaseNamespaces();
        for (PropfindEntry e : entries) {
            e.properties().found().keySet().forEach(n -> registerNamespace(nsPrefixes, n.namespaceUri()));
            e.properties().notFound().forEach(n -> registerNamespace(nsPrefixes, n.namespaceUri()));
        }

        StringBuilder sb = new StringBuilder(1024);
        writeMultistatusOpen(sb, nsPrefixes);

        for (PropfindEntry entry : entries) {
            sb.append("  <D:response>\n");
            sb.append("    <D:href>").append(XmlUtil.escape(entry.node().path().toHref(entry.node().isCollection()))).append("</D:href>\n");

            Map<DavPropertyName, DavPropertyValue> found = entry.properties().found();
            if (!found.isEmpty()) {
                sb.append("    <D:propstat>\n      <D:prop>\n");
                for (Map.Entry<DavPropertyName, DavPropertyValue> pe : found.entrySet()) {
                    writePropTag(sb, nsPrefixes, pe.getKey(), pe.getValue());
                }
                sb.append("      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n");
            }

            List<DavPropertyName> notFound = entry.properties().notFound();
            if (!notFound.isEmpty()) {
                sb.append("    <D:propstat>\n      <D:prop>\n");
                for (DavPropertyName missing : notFound) {
                    writeEmptyPropTag(sb, nsPrefixes, missing);
                }
                sb.append("      </D:prop>\n      <D:status>HTTP/1.1 404 Not Found</D:status>\n    </D:propstat>\n");
            }

            sb.append("  </D:response>\n");
        }

        sb.append("</D:multistatus>");
        return sb.toString();
    }

    public static String writeProppatch(DavPath path, boolean collection, Map<DavPropertyName, Integer> results) {
        Map<String, String> nsPrefixes = initBaseNamespaces();
        results.keySet().forEach(n -> registerNamespace(nsPrefixes, n.namespaceUri()));

        Map<Integer, List<DavPropertyName>> grouped = new LinkedHashMap<>();
        for (Map.Entry<DavPropertyName, Integer> e : results.entrySet()) {
            grouped.computeIfAbsent(e.getValue(), k -> new ArrayList<>()).add(e.getKey());
        }

        StringBuilder sb = new StringBuilder(512);
        writeMultistatusOpen(sb, nsPrefixes);
        sb.append("  <D:response>\n");
        sb.append("    <D:href>").append(XmlUtil.escape(path.toHref(collection))).append("</D:href>\n");

        for (Map.Entry<Integer, List<DavPropertyName>> group : grouped.entrySet()) {
            sb.append("    <D:propstat>\n      <D:prop>\n");
            for (DavPropertyName prop : group.getValue()) {
                writeEmptyPropTag(sb, nsPrefixes, prop);
            }
            sb.append("      </D:prop>\n      <D:status>HTTP/1.1 ").append(statusLine(group.getKey())).append("</D:status>\n    </D:propstat>\n");
        }

        sb.append("  </D:response>\n</D:multistatus>");
        return sb.toString();
    }

    public static String writeVersionTree(DavPath documentPath, List<DavVersion> versions) {
        Map<String, String> nsPrefixes = initBaseNamespaces();
        StringBuilder sb = new StringBuilder(1024);
        writeMultistatusOpen(sb, nsPrefixes);

        for (DavVersion v : versions) {
            String versionHref = documentPath.toHref(false) + "?version=" + XmlUtil.escape(v.versionLabel());
            sb.append("  <D:response>\n");
            sb.append("    <D:href>").append(versionHref).append("</D:href>\n");
            sb.append("    <D:propstat>\n      <D:prop>\n");
            sb.append("        <D:version-name>").append(XmlUtil.escape(v.versionLabel())).append("</D:version-name>\n");
            sb.append("        <D:creator-displayname>").append(XmlUtil.escape(v.creator())).append("</D:creator-displayname>\n");
            sb.append("        <D:creationdate>")
                    .append(v.createdAt() != null ? ISO_8601.format(v.createdAt().truncatedTo(ChronoUnit.SECONDS)) : "")
                    .append("</D:creationdate>\n");
            sb.append("        <D:getcontentlength>").append(v.contentLength()).append("</D:getcontentlength>\n");
            sb.append("        <D:getcontenttype>").append(XmlUtil.escape(v.contentType())).append("</D:getcontenttype>\n");
            sb.append("        <fn:VersionId>").append(XmlUtil.escape(v.versionId())).append("</fn:VersionId>\n");
            sb.append("        <fn:MajorVersion>").append(v.majorVersion()).append("</fn:MajorVersion>\n");
            sb.append("        <fn:MinorVersion>").append(v.minorVersion()).append("</fn:MinorVersion>\n");
            sb.append("        <fn:IsCurrentVersion>").append(v.currentVersion()).append("</fn:IsCurrentVersion>\n");
            sb.append("        <fn:IsReservation>").append(v.reservation()).append("</fn:IsReservation>\n");
            sb.append("      </D:prop>\n      <D:status>HTTP/1.1 200 OK</D:status>\n    </D:propstat>\n");
            sb.append("  </D:response>\n");
        }

        sb.append("</D:multistatus>");
        return sb.toString();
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

    private static void writeMultistatusOpen(StringBuilder sb, Map<String, String> nsPrefixes) {
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<D:multistatus");
        for (Map.Entry<String, String> ns : nsPrefixes.entrySet()) {
            sb.append(" xmlns:").append(ns.getValue()).append("=\"").append(XmlUtil.escape(ns.getKey())).append('"');
        }
        sb.append(">\n");
    }

    private static void writePropTag(
            StringBuilder sb,
            Map<String, String> nsPrefixes,
            DavPropertyName name,
            DavPropertyValue value
    ) {
        String qName = qualifiedTag(nsPrefixes, name);
        if (value.content().isEmpty()) {
            sb.append("        <").append(qName).append("/>\n");
            return;
        }
        String rendered = value.xmlFragment() ? value.content() : XmlUtil.escape(value.content());
        sb.append("        <").append(qName).append('>').append(rendered).append("</").append(qName).append(">\n");
    }

    private static void writeEmptyPropTag(StringBuilder sb, Map<String, String> nsPrefixes, DavPropertyName name) {
        sb.append("        <").append(qualifiedTag(nsPrefixes, name)).append("/>\n");
    }

    private static String qualifiedTag(Map<String, String> nsPrefixes, DavPropertyName name) {
        String prefix = nsPrefixes.get(name.namespaceUri());
        return (prefix == null || prefix.isEmpty()) ? name.localName() : prefix + ":" + name.localName();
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
