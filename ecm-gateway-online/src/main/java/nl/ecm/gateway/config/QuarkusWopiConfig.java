package nl.ecm.gateway.config;

import java.util.List;
import java.util.Optional;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import nl.ecm.gateway.core.config.WopiConfig;

/**
 * Quarkus / SmallRye Config binding for the framework-agnostic {@link WopiConfig} contract.
 *
 * <p>When migrating to Spring Boot, replace this interface with a {@code @ConfigurationProperties(prefix = "wopi")}
 * record/class implementing {@link WopiConfig}.
 */
@ConfigMapping(prefix = "wopi")
public interface QuarkusWopiConfig extends WopiConfig {

    @Override
    @WithDefault("true")
    boolean enabled();

    @Override
    @WithDefault("http://localhost:9980")
    String collaboraUrl();

    @Override
    @WithDefault("http://localhost:9980")
    String collaboraInternalUrl();

    @Override
    @WithDefault("http://host.docker.internal:8080")
    String hostUrl();

    @Override
    Optional<String> publicUrl();

    @Override
    @WithDefault("true")
    boolean proofKeyRequired();

    @Override
    @WithDefault("")
    String tokenSecret();

    @Override
    @WithDefault("3600")
    long tokenTtlSeconds();

    @Override
    @WithDefault("1800")
    long lockTimeoutSeconds();

    @Override
    @WithDefault("300")
    long minorCheckpointIntervalSeconds();

    @Override
    @WithDefault("/")
    String defaultFolder();

    @Override
    @WithDefault("oidc")
    String authMode();

    @Override
    @WithDefault("fnp8-editor,admin")
    List<String> editorRoles();

    @Override
    @WithDefault("fnp8-reader,fnp8-editor,admin")
    List<String> readerRoles();

    @Override
    Optional<String> oidcIssuer();

    @Override
    Optional<String> oidcClientId();

    @Override
    Optional<String> oidcClientSecret();

    @Override
    @WithDefault("http://localhost:8080/wopi/oidc/callback")
    String oidcRedirectUri();

    @Override
    @WithDefault("http://localhost:8080/wopi/ui")
    String oidcPostLogoutRedirectUri();

    @Override
    @WithDefault("false")
    boolean oidcDisableSslVerification();

    @Override
    @WithDefault("1000")
    int maxOidcSessions();

    @Override
    @WithDefault("28800")
    long oidcSessionMaxTtlSeconds();
}
