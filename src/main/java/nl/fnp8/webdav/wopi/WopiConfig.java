package nl.fnp8.webdav.wopi;

import java.util.List;
import java.util.Optional;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;

/**
 * Typed Quarkus configuration for the WOPI Host module (Collabora Online / Office Online / OnlyOffice),
 * cleanly separated from WebDAV protocol settings while sharing the FileNet backend and lock manager.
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
     * On Windows Docker Desktop, containers reach the Windows host via {@code http://host.docker.internal:8080}.
     */
    @WithDefault("http://host.docker.internal:8080")
    String hostUrl();

    /**
     * HMAC-SHA256 signing secret for short-lived WOPI {@code access_token} values.
     */
    @WithDefault("fnp8-wopi-dev-secret-change-in-production-32bytes!")
    String tokenSecret();

    @WithDefault("3600")
    long tokenTtlSeconds();

    /**
     * WOPI lock timeout in seconds (per WOPI spec default is 1800s = 30 minutes).
     */
    @WithDefault("1800")
    long lockTimeoutSeconds();

    /**
     * Minimum interval in seconds between Minor version checkpoints during a Collabora editing session.
     * Saves within this window overwrite the FileNet Reservation in place without creating extra versions.
     * Set to {@code 0} to commit every {@code PutFile} immediately as a Minor version.
     */
    @WithDefault("300")
    long minorCheckpointIntervalSeconds();

    /**
     * Default FileNet folder shown on the built-in {@code /wopi/ui} launcher page.
     */
    @WithDefault("/")
    String defaultFolder();

    /**
     * Identity provider mode for {@code /wopi/ui} and token minting:
     * <ul>
     *   <li>{@code hybrid} — accepts Keycloak OIDC login (cookie/Bearer JWT) AND allows local dev personas when not logged in</li>
     *   <li>{@code oidc} — strictly requires Keycloak OIDC login (redirects browser to Keycloak)</li>
     *   <li>{@code dev-users} — local developer personas only (used in unit tests)</li>
     * </ul>
     */
    @WithDefault("dev-users")
    String authMode();

    /**
     * Comma-separated Keycloak roles / ISVD groups that grant edit permission ({@code UserCanWrite=true}).
     */
    @WithDefault("fnp8-editor,admin")
    List<String> editorRoles();

    /**
     * Comma-separated Keycloak roles / ISVD groups that grant read access.
     */
    @WithDefault("fnp8-reader,fnp8-editor,admin,default-roles-master")
    List<String> readerRoles();

    /**
     * Optional Keycloak OIDC issuer URL (e.g. {@code https://keycloak.example.local/realms/master}).
     */
    Optional<String> oidcIssuer();

    /**
     * Optional Keycloak OIDC client ID (e.g. {@code fnp8-gateway}).
     */
    Optional<String> oidcClientId();

    /**
     * Optional Keycloak OIDC client secret for Confidential Authorization Code flow.
     */
    Optional<String> oidcClientSecret();

    @WithDefault("http://localhost:8080/wopi/oidc/callback")
    String oidcRedirectUri();

    @WithDefault("http://localhost:8080/wopi/ui")
    String oidcPostLogoutRedirectUri();

    /**
     * Disables TLS certificate verification for non-prod self-signed lab routes (e.g. {@code *.example.local}).
     */
    @WithDefault("true")
    boolean oidcDisableSslVerification();

    /**
     * FileNet Content Services GraphQL endpoint for validating ACCE metadata and per-user permissions.
     */
    @WithDefault("https://filenet.example.local/content-services-graphql/graphql")
    String graphqlUrl();
}
