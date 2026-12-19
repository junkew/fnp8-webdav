package nl.ecm.gateway.protocol.webdav.xml;

import java.util.ArrayList;
import java.util.List;

import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPropertyName;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Parsed RFC 3253 {@code REPORT} request body (currently supporting {@code DAV:version-tree},
 * extensible for future report types like {@code expand-property} or {@code principal-match}).
 */
public record ReportRequest(String reportNamespace, String reportLocalName, List<DavPropertyName> requestedProperties) {

    public static ReportRequest parse(String xml) {
        if (xml == null || xml.isBlank()) {
            throw DavException.badRequest("REPORT requires an XML body (e.g. <D:version-tree xmlns:D=\"DAV:\"/>)");
        }
        Document doc = XmlUtil.parse(xml);
        Element root = doc.getDocumentElement();
        if (root == null) {
            throw DavException.badRequest("Empty REPORT XML");
        }

        List<DavPropertyName> props = new ArrayList<>();
        Element propEl = XmlUtil.firstChildElement(root, "prop");
        if (propEl != null) {
            NodeList children = propEl.getChildNodes();
            for (int i = 0; i < children.getLength(); i++) {
                if (children.item(i) instanceof Element child) {
                    props.add(new DavPropertyName(XmlUtil.namespace(child), XmlUtil.localName(child)));
                }
            }
        }

        return new ReportRequest(XmlUtil.namespace(root), XmlUtil.localName(root), List.copyOf(props));
    }

    public boolean isVersionTree() {
        return DavNamespaces.DAV.equals(reportNamespace) && "version-tree".equals(reportLocalName);
    }
}
