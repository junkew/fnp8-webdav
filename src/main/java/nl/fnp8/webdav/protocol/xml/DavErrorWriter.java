package nl.fnp8.webdav.protocol.xml;

/**
 * Writes RFC 4918 §16 {@code <D:error>} precondition/postcondition responses.
 */
public final class DavErrorWriter {

    private DavErrorWriter() {
    }

    public static String writePreconditionError(String preconditionLocalName) {
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                + "<D:error xmlns:D=\"DAV:\"><D:" + XmlUtil.escape(preconditionLocalName) + "/></D:error>";
    }
}
