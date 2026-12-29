package nl.ecm.gateway.config;

import java.util.List;
import java.util.Optional;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.VersioningPolicy;

/**
 * Quarkus / SmallRye Config binding for the framework-agnostic {@link GatewayConfig} contract.
 *
 * <p>When migrating to Spring Boot, replace this interface with a {@code @ConfigurationProperties(prefix = "gateway")}
 * record/class implementing {@link GatewayConfig}.
 */
@ConfigMapping(prefix = "gateway")
public interface QuarkusGatewayConfig extends GatewayConfig {

    @Override
    @WithDefault("memory")
    String backend();

    @Override
    QuarkusVersioningConfig versioning();

    @Override
    QuarkusVisibilityConfig visibility();

    @Override
    QuarkusSecurityConfig security();

    @Override
    QuarkusAuditConfig audit();

    @Override
    QuarkusWebDavConfig webdav();

    @Override
    QuarkusFileSystemConfig filesystem();

    @Override
    QuarkusFileNetConfig filenet();

    @Override
    QuarkusStateConfig state();

    @Override
    QuarkusRbacConfig rbac();

    @Override
    QuarkusClusterConfig cluster();

    @Override
    QuarkusConcurrencyConfig concurrency();

    @Override
    QuarkusODataConfig odata();

    interface QuarkusVersioningConfig extends VersioningConfig {
        @Override
        @WithDefault("MINOR_ON_PUT")
        VersioningPolicy policy();

        @Override
        @WithDefault("true")
        boolean checkinAsMajorVersion();
    }

    interface QuarkusVisibilityConfig extends VisibilityConfig {
        @Override
        @WithDefault("true")
        boolean hideOsJunkFiles();

        @Override
        @WithDefault("true")
        boolean hideHiddenContainers();

        @Override
        @WithDefault("IsHiddenContainer")
        String hiddenPropertyName();

        @Override
        @WithDefault("/CodeModules,/Preferences,/ClbTeamspaces")
        List<String> hiddenPaths();

        @Override
        @WithDefault("admin,fnp8-admin")
        List<String> bypassRoles();
    }

    interface QuarkusSecurityConfig extends SecurityConfig {
        @Override
        @WithDefault("true")
        boolean requireHttps();

        @Override
        @WithDefault("false")
        boolean allowInsecureDevModes();

        @Override
        @WithDefault("false")
        boolean trustForwardedHeaders();

        @Override
        @WithDefault("true")
        boolean rateLimitEnabled();

        @Override
        @WithDefault("5000")
        int rateLimitReadRequestsPerMinute();

        @Override
        @WithDefault("120")
        int rateLimitContentDownloadRequestsPerMinute();

        @Override
        @WithDefault("600")
        int rateLimitRequestsPerMinute();

        @Override
        @WithDefault("2000")
        int rateLimitChunkRequestsPerMinute();

        @Override
        @WithDefault("60")
        int rateLimitAuthRequestsPerMinute();

        @Override
        @WithDefault("10")
        int authFailureAlertThreshold();

        @Override
        @WithDefault("262144")
        int maxXmlBodyBytes();

        @Override
        @WithDefault("1000")
        int maxPropfindEntries();

        @Override
        @WithDefault("false")
        boolean allowInfinityPropfind();
    }

    interface QuarkusAuditConfig extends AuditConfig {
        @Override
        @WithDefault("true")
        boolean enabled();

        @Override
        @WithDefault("true")
        boolean logXmlBodies();

        @Override
        @WithDefault("16384")
        int maxXmlLogBytes();
    }

    interface QuarkusWebDavConfig extends WebDavConfig {
        @Override
        @WithDefault("basic-passthrough")
        String authMode();

        @Override
        @WithDefault("ECM Gateway WebDAV")
        String basicRealm();

        @Override
        @WithDefault("true")
        boolean msWdvmeEnabled();

        @Override
        @WithDefault("480")
        int tokenTtlMinutes();

        @Override
        QuarkusChunkedUploadConfig chunkedUploads();
    }

    interface QuarkusChunkedUploadConfig extends ChunkedUploadConfig {
        @Override
        @WithDefault("true")
        boolean enabled();

        @Override
        @WithDefault("/dav/uploads")
        String stagingPrefix();

        @Override
        @WithDefault("./sandbox-state/uploads")
        String stagingDir();

        @Override
        @WithDefault("104857600")
        long maxChunkBytes();

        @Override
        @WithDefault("5368709120")
        long maxTotalBytes();

        @Override
        @WithDefault("120")
        int ttlMinutes();

        @Override
        @WithDefault("10")
        int maxActivePerUser();
    }

    interface QuarkusFileSystemConfig extends FileSystemConfig {
        @Override
        @WithDefault("./sandbox-data")
        String rootDir();

        @Override
        @WithDefault("false")
        boolean readOnly();
    }

    interface QuarkusFileNetConfig extends FileNetConfig {
        @Override
        @WithDefault("T1")
        String env();

        @Override
        Optional<String> configFile();

        @Override
        @WithDefault("/")
        String rootFolder();

        @Override
        @WithDefault("Document")
        String defaultDocumentClass();

        @Override
        @WithDefault("true")
        boolean propagateOidcToken();

        @Override
        Optional<String> oidcTokenHeader();

        @Override
        Optional<String> oidcUri();

        @Override
        @WithDefault("false")
        boolean eagerFetchObjectStore();

        @Override
        @WithDefault("false")
        boolean cbrEnabled();

        @Override
        @WithDefault("120")
        int subjectCacheTtlSeconds();

        @Override
        @WithDefault("200")
        int defaultPageSize();

        @Override
        @WithDefault("30")
        int folderCacheTtlSeconds();

        @Override
        @WithDefault("5")
        int nodeCacheTtlSeconds();
    }

    interface QuarkusStateConfig extends StateConfig {
        @Override
        @WithDefault("filesystem")
        String backend();

        @Override
        @WithDefault("./sandbox-state")
        String filesystemDir();

        @Override
        QuarkusPostgresStateConfig postgres();
    }

    interface QuarkusPostgresStateConfig extends PostgresStateConfig {
        @Override
        Optional<String> jdbcUrl();

        @Override
        Optional<String> username();

        @Override
        Optional<String> password();

        @Override
        @WithDefault("true")
        boolean autoCreateSchema();

        @Override
        @WithDefault("20")
        int maxPoolSize();

        @Override
        @WithDefault("2")
        int minIdle();

        @Override
        @WithDefault("10000")
        long connectionTimeoutMs();

        @Override
        @WithDefault("300000")
        long idleTimeoutMs();

        @Override
        @WithDefault("1800000")
        long maxLifetimeMs();
    }

    interface QuarkusClusterConfig extends ClusterConfig {
        @Override
        @WithDefault("auto")
        String lockBackend();

        @Override
        @WithDefault("auto")
        String sessionBackend();
    }

    interface QuarkusConcurrencyConfig extends ConcurrencyConfig {
        @Override
        @WithDefault("128")
        int maxConcurrentBackendCalls();

        @Override
        @WithDefault("5000")
        long acquireTimeoutMs();

        @Override
        @WithDefault("15")
        int shutdownDrainSeconds();
    }

    interface QuarkusODataConfig extends ODataConfig {
        @Override
        @WithDefault("true")
        boolean enabled();

        @Override
        @WithDefault("true")
        boolean sharepointCompatEnabled();

        @Override
        @WithDefault("default")
        String defaultDriveId();

        @Override
        @WithDefault("Documents")
        String defaultDriveName();

        @Override
        @WithDefault("200")
        int maxPageSize();

        @Override
        @WithDefault("536870912")
        long maxUploadSessionBytes();
    }

    interface QuarkusRbacConfig extends RbacConfig {
        @Override
        @WithDefault("false")
        boolean enforce();

        @Override
        @WithDefault("false")
        boolean denyByDefault();
    }
}
