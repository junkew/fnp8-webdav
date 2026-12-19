package nl.ecm.gateway.core.domain;

/**
 * Property mutation instruction parsed from RFC 4918 {@code PROPPATCH}.
 */
public record DavPropertyUpdate(Operation operation, DavPropertyName name, String value) {

    public enum Operation {
        SET,
        REMOVE
    }

    public static DavPropertyUpdate set(DavPropertyName name, String value) {
        return new DavPropertyUpdate(Operation.SET, name, value);
    }

    public static DavPropertyUpdate remove(DavPropertyName name) {
        return new DavPropertyUpdate(Operation.REMOVE, name, null);
    }
}
