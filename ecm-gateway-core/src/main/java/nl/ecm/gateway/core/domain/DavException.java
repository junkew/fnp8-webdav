package nl.ecm.gateway.core.domain;

/**
 * HTTP / WebDAV / WOPI protocol exception carrying an HTTP status code and optional RFC 4918 precondition tag.
 */
public class DavException extends RuntimeException {

    private final int statusCode;
    private final String preconditionElement;

    public DavException(int statusCode, String message) {
        this(statusCode, message, null, null);
    }

    public DavException(int statusCode, String message, String preconditionElement) {
        this(statusCode, message, preconditionElement, null);
    }

    public DavException(int statusCode, String message, String preconditionElement, Throwable cause) {
        super(message, cause);
        this.statusCode = statusCode;
        this.preconditionElement = preconditionElement;
    }

    public int statusCode() {
        return statusCode;
    }

    public String preconditionElement() {
        return preconditionElement;
    }

    public static DavException badRequest(String msg) {
        return new DavException(400, msg);
    }

    public static DavException unauthorized(String msg) {
        return new DavException(401, msg);
    }

    public static DavException forbidden(String msg) {
        return new DavException(403, msg);
    }

    public static DavException forbidden(String msg, String precondition) {
        return new DavException(403, msg, precondition);
    }

    public static DavException notFound(String msg) {
        return new DavException(404, msg);
    }

    public static DavException methodNotAllowed(String msg) {
        return new DavException(405, msg);
    }

    public static DavException conflict(String msg) {
        return new DavException(409, msg);
    }

    public static DavException preconditionFailed(String msg, String precondition) {
        return new DavException(412, msg, precondition);
    }

    public static DavException locked(String msg) {
        return new DavException(423, msg, "lock-token-submitted");
    }

    public static DavException notImplemented(String msg) {
        return new DavException(501, msg);
    }

    public static DavException internalError(String msg, Throwable cause) {
        return new DavException(500, msg, null, cause);
    }
}
