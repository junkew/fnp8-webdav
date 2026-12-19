package nl.ecm.gateway.protocol.webdav.xml;

/**
 * Writes RFC 4918 §16 {@code <D:error>} precondition/postcondition responses.
 */
public final class DavErrorWriter {

    private DavErrorWriter() {
    }

    public static String writePreconditionError(String preconditionLocalName) {
        return writePreconditionError(preconditionLocalName, null);
    }

    public static String writePreconditionError(String preconditionLocalName, String message) {
        StringBuilder sb = new StringBuilder(160);
        sb.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        sb.append("<D:error xmlns:D=\"DAV:\" xmlns:ecm=\"urn:ecm:folder:policy\"><D:")
                .append(XmlUtil.escape(preconditionLocalName))
                .append("/>");
        if (message != null && !message.isBlank()) {
            sb.append("<ecm:message>").append(XmlUtil.escape(message)).append("</ecm:message>");
        }
        sb.append("</D:error>");
        return sb.toString();
    }
}
