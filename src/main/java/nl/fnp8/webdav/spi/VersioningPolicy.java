package nl.fnp8.webdav.spi;

/**
 * Controls how WebDAV {@code LOCK}, {@code PUT}, and {@code UNLOCK} map to FileNet versioning.
 */
public enum VersioningPolicy {
    /**
     * Each {@code PUT} (Ctrl+S / Word AutoSave) immediately checks in a new <b>Minor version</b>
     * ({@code 0.1}, {@code 5.1}, {@code 5.2}, ...) without leaving an open FileNet Reservation if
     * the client crashes. On clean {@code UNLOCK}, if content was modified, the latest Minor version
     * is promoted to a <b>Major version</b> ({@code 1.0}, {@code 6.0}) via {@code Document.promoteVersion()}.
     */
    MINOR_ON_PUT,

    /**
     * {@code LOCK} checks out the document (creates a FileNet Reservation), {@code PUT} updates the
     * Reservation without checking in, and {@code UNLOCK} checks it in (or cancels if unmodified).
     */
    LOCK_BASED,

    /**
     * Every {@code PUT} immediately checks out, updates content, and checks in a new Major version.
     */
    AUTO_VERSION
}
