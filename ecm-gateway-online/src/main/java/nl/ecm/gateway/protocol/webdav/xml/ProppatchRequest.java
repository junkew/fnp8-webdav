package nl.ecm.gateway.protocol.webdav.xml;

import java.util.ArrayList;
import java.util.List;

import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Parsed RFC 4918 {@code PROPPATCH} ({@code <D:propertyupdate>}) request body.
 */
public record ProppatchRequest(List<DavPropertyUpdate> updates) {

    public static ProppatchRequest parse(String xml) {
        if (xml == null || xml.isBlank()) {
            throw DavException.badRequest("PROPPATCH requires a <propertyupdate> XML body");
        }
        Document doc = XmlUtil.parse(xml);
        Element root = doc.getDocumentElement();
        if (root == null || !"propertyupdate".equals(XmlUtil.localName(root))) {
            throw DavException.badRequest("Expected <propertyupdate> root element");
        }

        List<DavPropertyUpdate> updates = new ArrayList<>();
        NodeList ops = root.getChildNodes();
        for (int i = 0; i < ops.getLength(); i++) {
            if (!(ops.item(i) instanceof Element opEl)) {
                continue;
            }
            String opName = XmlUtil.localName(opEl);
            boolean isSet = "set".equals(opName);
            boolean isRemove = "remove".equals(opName);
            if (!isSet && !isRemove) {
                continue;
            }
            Element propEl = XmlUtil.firstChildElement(opEl, "prop");
            if (propEl == null) {
                continue;
            }
            NodeList propNodes = propEl.getChildNodes();
            for (int j = 0; j < propNodes.getLength(); j++) {
                if (propNodes.item(j) instanceof Element p) {
                    DavPropertyName name = new DavPropertyName(XmlUtil.namespace(p), XmlUtil.localName(p));
                    if (isSet) {
                        updates.add(DavPropertyUpdate.set(name, p.getTextContent()));
                    } else {
                        updates.add(DavPropertyUpdate.remove(name));
                    }
                }
            }
        }
        return new ProppatchRequest(List.copyOf(updates));
    }
}
