package nl.fnp8.webdav.spi;

/**
 * Authenticated caller identity carried through a WebDAV request.
 *
 * <p>When running in {@code BASIC_PASSTHROUGH} mode, {@code username} and {@code password}
 * are forwarded to FileNet {@code UserContext.createSubject(...)}.
 */
public record DavPrincipal(String username, String password, boolean passthroughCredentials) {

    public static DavPrincipal serviceAccount(String label) {
        return new DavPrincipal(label == null || label.isBlank() ? "service-account" : label, null, false);
    }

    public static DavPrincipal basic(String username, String password) {
        return new DavPrincipal(username, password, true);
    }

    @Override
    public String toString() {
        return "DavPrincipal[username=" + username + ", passthrough=" + passthroughCredentials + "]";
    }
}
