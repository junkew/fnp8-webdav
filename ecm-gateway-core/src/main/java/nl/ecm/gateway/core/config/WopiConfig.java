package nl.ecm.gateway.core.config;

import java.util.List;
import java.util.Optional;

/**
 * Framework-agnostic configuration contract for the WOPI Host protocol module
 * (Collabora Online / Office Online / OnlyOffice).
 *
 * <p>Bound to Quarkus via {@code QuarkusWopiConfig} ({@code @ConfigMapping(prefix = "wopi")})
 * and directly bindable to Spring Boot via {@code @ConfigurationProperties(prefix = "wopi")}.
 */
public interface WopiConfig {

    boolean enabled();

    /**
     * Public Collabora Online URL reachable by the user's browser (for loading the editor iframe).
     */
    String collaboraUrl();

    /**
     * Internal Collabora Online URL reachable by the gateway for fetching {@code /hosting/discovery}.
     */
    String collaboraInternalUrl();

    /**
     * Base URL of THIS WOPI Host as reachable from inside the Collabora Online container.
     */
    String hostUrl();

    /**
     * Optional public browser origin of THIS gateway used for WOPI {@code PostMessageOrigin}.
     */
    Optional<String> publicUrl();

    /**
     * Enforces cryptographic MS-WOPI {@code X-WOPI-Proof} / {@code X-WOPI-TimeStamp} verification.
     */
    boolean proofKeyRequired();

    /**
     * HMAC-SHA256 signing secret for short-lived WOPI {@code access_token} values (min 32 bytes in production).
     */
    String tokenSecret();

    long tokenTtlSeconds();

    long lockTimeoutSeconds();

    /**
     * Minimum interval in seconds between Minor version checkpoints during a Collabora editing session.
     */
    long minorCheckpointIntervalSeconds();

    String defaultFolder();

    /**
     * Identity mode for {@code /wopi/ui} and token minting: {@code oidc}, {@code hybrid}, or {@code dev-users}.
     */
    String authMode();

    List<String> editorRoles();

    List<String> readerRoles();

    Optional<String> oidcIssuer();

    Optional<String> oidcClientId();

    Optional<String> oidcClientSecret();

    String oidcRedirectUri();

    String oidcPostLogoutRedirectUri();

    boolean oidcDisableSslVerification();

    /**
     * Maximum number of active server-side OIDC browser sessions kept in memory.
     */
    int maxOidcSessions();

    /**
     * Maximum lifetime in seconds for a refresh-token-backed OIDC browser session (default: 8 hours).
     * Individual short-lived {@code access_token} JWTs (e.g. Keycloak's 60-second master realm default)
     * are transparently renewed via {@code grant_type=refresh_token} within this window.
     */
    default long oidcSessionMaxTtlSeconds() {
        return 28_800L;
    }
}
