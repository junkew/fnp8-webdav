package nl.ecm.gateway.core.domain;

/**
 * Namespace-qualified property identifier (XML namespace URI + local name).
 */
public record DavPropertyName(String namespaceUri, String localName) {

    public DavPropertyName {
        namespaceUri = namespaceUri == null ? "" : namespaceUri.trim();
        localName = localName == null ? "" : localName.trim();
    }
}
