package nl.ecm.gateway.core.domain;

/**
 * Controls how WebDAV {@code LOCK} / {@code PUT} / {@code UNLOCK} map onto ECM document versions.
 */
public enum VersioningPolicy {

    /**
     * Each {@code PUT} immediately commits a Minor version ({@code 5.1}, {@code 5.2}, ...) with zero open
     * Reservations on client crash; clean {@code UNLOCK} promotes the latest Minor to a Major version ({@code 6.0}).
     */
    MINOR_ON_PUT,

    /**
     * {@code LOCK} checks out the document (Reservation), {@code PUT} updates the Reservation, and
     * {@code UNLOCK} checks in when modified (or cancels checkout when unmodified).
     */
    LOCK_BASED,

    /**
     * Every {@code PUT} immediately checks in a new Major version.
     */
    AUTO_VERSION
}
