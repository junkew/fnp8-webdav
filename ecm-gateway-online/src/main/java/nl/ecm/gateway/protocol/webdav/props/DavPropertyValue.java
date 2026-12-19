package nl.ecm.gateway.protocol.webdav.props;

/**
 * Property value returned by a {@link PropertyProvider} — either plain text (XML-escaped on write)
 * or a pre-built XML inner fragment (e.g. {@code <D:collection/>} or {@code <D:activelock>...</D:activelock>}).
 */
public record DavPropertyValue(String content, boolean xmlFragment) {

    public static DavPropertyValue text(String value) {
        return new DavPropertyValue(value == null ? "" : value, false);
    }

    public static DavPropertyValue xml(String rawInnerXml) {
        return new DavPropertyValue(rawInnerXml == null ? "" : rawInnerXml, true);
    }
}
