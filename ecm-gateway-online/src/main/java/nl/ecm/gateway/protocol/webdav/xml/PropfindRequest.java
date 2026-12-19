package nl.ecm.gateway.protocol.webdav.xml;

import java.util.ArrayList;
import java.util.List;

import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPropertyName;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

/**
 * Parsed RFC 4918 {@code PROPFIND} request body.
 */
public record PropfindRequest(Mode mode, List<DavPropertyName> requestedProperties) {

    public enum Mode {
        ALLPROP,
        PROPNAME,
        PROP
    }

    public static PropfindRequest parse(String xml) {
        if (xml == null || xml.isBlank()) {
            // RFC 4918 §9.1: empty PROPFIND body MUST be treated as allprop
            return new PropfindRequest(Mode.ALLPROP, List.of());
        }
        Document doc = XmlUtil.parse(xml);
        Element root = doc.getDocumentElement();
        if (root == null || !"propfind".equals(XmlUtil.localName(root))) {
            throw DavException.badRequest("Expected <propfind> root element");
        }

        if (XmlUtil.firstChildElement(root, "propname") != null) {
            return new PropfindRequest(Mode.PROPNAME, List.of());
        }
        if (XmlUtil.firstChildElement(root, "allprop") != null) {
            return new PropfindRequest(Mode.ALLPROP, List.of());
        }

        Element propEl = XmlUtil.firstChildElement(root, "prop");
        if (propEl != null) {
            List<DavPropertyName> props = new ArrayList<>();
            NodeList children = propEl.getChildNodes();
            for (int i = 0; i < children.getLength(); i++) {
                if (children.item(i) instanceof Element child) {
                    props.add(new DavPropertyName(XmlUtil.namespace(child), XmlUtil.localName(child)));
                }
            }
            return new PropfindRequest(Mode.PROP, List.copyOf(props));
        }

        return new PropfindRequest(Mode.ALLPROP, List.of());
    }
}
