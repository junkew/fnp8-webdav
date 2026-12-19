package nl.ecm.gateway.protocol.webdav.xml;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import nl.ecm.gateway.core.domain.DavException;
import org.w3c.dom.Document;
import org.w3c.dom.Element;

/**
 * Parsed RFC 4918 {@code LOCK} ({@code <D:lockinfo>}) request body and {@code Timeout} header.
 */
public record LockRequest(String scope, String type, String owner, long timeoutSeconds, boolean refresh) {

    private static final long DEFAULT_TIMEOUT_SECONDS = 3600L;
    private static final long MAX_TIMEOUT_SECONDS = 86400L;
    private static final Pattern SECOND_PATTERN = Pattern.compile("Second-(\\d+)", Pattern.CASE_INSENSITIVE);

    public static LockRequest parse(String xml, String timeoutHeader, String defaultOwner) {
        long timeout = parseTimeout(timeoutHeader);
        if (xml == null || xml.isBlank()) {
            // Empty LOCK body = lock refresh per RFC 4918 §9.10.2
            return new LockRequest("exclusive", "write", defaultOwner, timeout, true);
        }

        Document doc = XmlUtil.parse(xml);
        Element root = doc.getDocumentElement();
        if (root == null || !"lockinfo".equals(XmlUtil.localName(root))) {
            throw DavException.badRequest("Expected <lockinfo> root element");
        }

        String scope = "exclusive";
        Element scopeEl = XmlUtil.firstChildElement(root, "lockscope");
        if (scopeEl != null && XmlUtil.firstChildElement(scopeEl, "shared") != null) {
            scope = "shared";
        }

        String owner = defaultOwner;
        Element ownerEl = XmlUtil.firstChildElement(root, "owner");
        if (ownerEl != null && ownerEl.getTextContent() != null && !ownerEl.getTextContent().isBlank()) {
            owner = ownerEl.getTextContent().trim();
        }

        return new LockRequest(scope, "write", owner, timeout, false);
    }

    private static long parseTimeout(String header) {
        if (header == null || header.isBlank()) {
            return DEFAULT_TIMEOUT_SECONDS;
        }
        Matcher m = SECOND_PATTERN.matcher(header);
        if (m.find()) {
            try {
                long parsed = Long.parseLong(m.group(1));
                return Math.max(60L, Math.min(parsed, MAX_TIMEOUT_SECONDS));
            } catch (NumberFormatException ignore) {
            }
        }
        return DEFAULT_TIMEOUT_SECONDS;
    }
}
