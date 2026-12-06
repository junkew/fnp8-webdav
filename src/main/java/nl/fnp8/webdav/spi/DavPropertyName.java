package nl.fnp8.webdav.spi;

import java.util.Objects;

/**
 * Qualified XML property name (namespace URI + local name), e.g. {@code ("DAV:", "displayname")}
 * or {@code ("urn:filenet:p8:props", "DocumentTitle")}.
 */
public record DavPropertyName(String namespaceUri, String localName) {

    public DavPropertyName {
        namespaceUri = namespaceUri == null ? "" : namespaceUri.trim();
        Objects.requireNonNull(localName, "localName must not be null");
        localName = localName.trim();
    }

    public String qualifiedKey() {
        return namespaceUri.isEmpty() ? localName : "{" + namespaceUri + "}" + localName;
    }
}
