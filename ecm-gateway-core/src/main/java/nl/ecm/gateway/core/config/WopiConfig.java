package nl.ecm.gateway.core.config;

import java.util.List;
import java.util.Optional;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;

/**
 * Typed Quarkus configuration for the WOPI Host protocol module (Collabora Online / Office Online / OnlyOffice).
 *
 * <p>Defaults are production-safe ({@code authMode=oidc}, {@code oidcDisableSslVerification=false},
 * no hardcoded production secret).
 */
@ConfigMapping(prefix = "wopi")
public interface WopiConfig {

    @WithDefault("true")
    boolean enabled();

    /**
     * Public Collabora Online URL reachable by the user's browser (for loading the editor iframe).
     */
    @WithDefault("http://localhost:9980")
    String collaboraUrl();

    /**
     * Internal Collabora Online URL reachable by Quarkus for fetching {@code /hosting/discovery}.
     */
    @WithDefault("http://localhost:9980")
    String collaboraInternalUrl();

    /**
     * Base URL of THIS Quarkus WOPI Host as reachable from inside the Collabora Online container.
     */
    @WithDefault("http://host.docker.internal:8080")
    String hostUrl();

    /**
     * Optional public browser origin of THIS gateway used for WOPI {@code PostMessageOrigin}.
     */
    Optional<String> publicUrl();

    /**
     * Enforces cryptographic MS-WOPI {@code X-WOPI-Proof} / {@code X-WOPI-TimeStamp} verification
     * against Collabora's {@code /hosting/discovery} RSA {@code <proof-key>}. Enabled by default for
     * production security; may be disabled in {@code %test} / {@code %dev} without live discovery.
     */
    @WithDefault("true")
    boolean proofKeyRequired();

    /**
     * HMAC-SHA256 signing secret for short-lived WOPI {@code access_token} values (min 32 bytes in production).
     */
    @WithDefault("")
    String tokenSecret();

    @WithDefault("3600")
    long tokenTtlSeconds();

    @WithDefault("1800")
    long lockTimeoutSeconds();

    /**
     * Minimum interval in seconds between Minor version checkpoints during a Collabora editing session.
     * Saves within this window overwrite the Reservation in place without creating extra versions.
     */
    @WithDefault("300")
    long minorCheckpointIntervalSeconds();

    @WithDefault("/")
    String defaultFolder();

    /**
     * Identity mode for {@code /wopi/ui} and token minting:
     * <ul>
     *   <li>{@code oidc} (prod default) — requires Keycloak OIDC login or JWKS-verified Bearer JWT</li>
     *   <li>{@code hybrid} (dev only) — supports Keycloak OIDC login + local dev personas</li>
     *   <li>{@code dev-users} (dev/test only) — local developer personas</li>
     * </ul>
     */
    @WithDefault("oidc")
    String authMode();

    @WithDefault("fnp8-editor,admin")
    List<String> editorRoles();

    @WithDefault("fnp8-reader,fnp8-editor,admin")
    List<String> readerRoles();

    Optional<String> oidcIssuer();

    Optional<String> oidcClientId();

    Optional<String> oidcClientSecret();

    @WithDefault("http://localhost:8080/wopi/oidc/callback")
    String oidcRedirectUri();

    @WithDefault("http://localhost:8080/wopi/ui")
    String oidcPostLogoutRedirectUri();

    /**
     * Disables TLS certificate verification for non-prod self-signed lab routes.
     * Defaults to {@code false} and is blocked in production by {@code SecurityPostureValidator}.
     */
    @WithDefault("false")
    boolean oidcDisableSslVerification();

    /**
     * Maximum number of active server-side OIDC browser sessions kept in memory.
     */
    @WithDefault("1000")
    int maxOidcSessions();
}
