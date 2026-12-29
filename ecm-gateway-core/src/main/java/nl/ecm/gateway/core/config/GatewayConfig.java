package nl.ecm.gateway.core.config;

import java.util.List;
import java.util.Optional;

import nl.ecm.gateway.core.domain.VersioningPolicy;

/**
 * Framework-agnostic configuration contract for the ECM WebDAV, REST, OData/Graph &amp; WOPI Gateway.
 *
 * <p>Bound to Quarkus via {@code QuarkusGatewayConfig} ({@code @ConfigMapping(prefix = "gateway")})
 * and directly bindable to Spring Boot via {@code @ConfigurationProperties(prefix = "gateway")}.
 * Fail-safe production defaults are enforced: HTTPS is required by default, TLS verification is
 * enabled, and insecure development modes are disabled unless explicitly enabled in non-prod profiles.
 */
public interface GatewayConfig {

    /**
     * Active ECM storage backend name: {@code memory}, {@code filesystem}, {@code filenet}
     * (or future plugins such as {@code opentext}).
     */
    String backend();

    VersioningConfig versioning();

    VisibilityConfig visibility();

    SecurityConfig security();

    AuditConfig audit();

    WebDavConfig webdav();

    FileSystemConfig filesystem();

    FileNetConfig filenet();

    StateConfig state();

    RbacConfig rbac();

    ClusterConfig cluster();

    ConcurrencyConfig concurrency();

    ODataConfig odata();

    interface VersioningConfig {
        VersioningPolicy policy();

        /**
         * Whether clean {@code UNLOCK} / {@code CHECKIN} produces a released Major version.
         */
        boolean checkinAsMajorVersion();
    }

    interface VisibilityConfig {
        /**
         * Hides OS metadata junk files ({@code .DS_Store}, {@code ._*}, {@code Thumbs.db}, {@code desktop.ini}).
         */
        boolean hideOsJunkFiles();

        /**
         * Hides ECM folders/nodes whose {@link #hiddenPropertyName()} evaluates to {@code true}
         * (e.g. FileNet {@code IsHiddenContainer=true} on {@code CodeModules}).
         */
        boolean hideHiddenContainers();

        String hiddenPropertyName();

        /**
         * Repository paths hidden from regular users (e.g. {@code /CodeModules,/Preferences,/ClbTeamspaces}).
         */
        List<String> hiddenPaths();

        /**
         * Roles or LDAP/ISVD groups allowed to see hidden folders/containers.
         */
        List<String> bypassRoles();
    }

    interface SecurityConfig {
        /**
         * Requires HTTPS (or {@code X-Forwarded-Proto: https} when {@link #trustForwardedHeaders()} is enabled).
         */
        boolean requireHttps();

        /**
         * Guards against accidentally deploying development-only modes ({@code service-account},
         * {@code dev-users}, {@code hybrid}, trust-all TLS, default dev secrets) into production.
         */
        boolean allowInsecureDevModes();

        /**
         * Whether {@code X-Forwarded-Proto} and {@code X-Forwarded-For} headers from a trusted reverse proxy
         * or OpenShift/MicroShift Route may be honored. Defaults to {@code false} to prevent header spoofing.
         */
        boolean trustForwardedHeaders();

        /**
         * Enables per-IP rate limiting ({@code 429 Too Many Requests}) and burst abuse detection.
         */
        boolean rateLimitEnabled();

        /**
         * Maximum WebDAV/REST metadata read requests per minute per client IP.
         */
        int rateLimitReadRequestsPerMinute();

        /**
         * Default maximum binary document content downloads per minute per user (DLP protection).
         */
        int rateLimitContentDownloadRequestsPerMinute();

        /**
         * Maximum general write requests per minute per client IP.
         */
        int rateLimitRequestsPerMinute();

        /**
         * Maximum WebDAV chunked-upload {@code PUT} requests per minute per client IP.
         */
        int rateLimitChunkRequestsPerMinute();

        /**
         * Stricter limit per minute per client IP for auth/OIDC/token/policy endpoints.
         */
        int rateLimitAuthRequestsPerMinute();

        /**
         * Number of {@code 401}/{@code 403} responses from a single IP within 60s before raising
         * a {@code SECURITY_ALERT} ({@code AUTH_FAILURE_SPIKE}) toward Loki/OTel.
         */
        int authFailureAlertThreshold();

        /**
         * Maximum size in bytes for buffered WebDAV XML request bodies.
         */
        int maxXmlBodyBytes();

        /**
         * Maximum number of entries returned in a single {@code PROPFIND} response (anti-amplification cap).
         */
        int maxPropfindEntries();

        /**
         * Whether {@code PROPFIND Depth: infinity} is permitted (RFC 4918 §9.1 recommends rejecting it with 403).
         */
        boolean allowInfinityPropfind();
    }

    interface AuditConfig {
        boolean enabled();

        boolean logXmlBodies();

        int maxXmlLogBytes();
    }

    interface WebDavConfig {
        /**
         * WebDAV authentication mode: {@code oidc-token}, {@code basic-passthrough}, or {@code service-account} (dev only).
         */
        String authMode();

        String basicRealm();

        /**
         * Enables Microsoft WebDAV Mini-Redirector / Office compatibility headers ({@code MS-Author-Via: DAV}, Win32 props).
         */
        boolean msWdvmeEnabled();

        /**
         * Default lifetime in minutes for short opaque WebDAV Phantom Tokens ({@code ecm_dav_...}).
         * When {@code gateway.filenet.propagate-oidc-token=true}, tokens are automatically capped
         * to the underlying Keycloak JWT expiration.
         */
        int tokenTtlMinutes();

        ChunkedUploadConfig chunkedUploads();
    }

    interface ChunkedUploadConfig {
        /**
         * Enables Nextcloud/ownCloud-compatible {@code /dav/uploads/{user}/{transfer-id}} chunked uploads.
         */
        boolean enabled();

        /**
         * Virtual WebDAV path prefix for chunk staging (default {@code /dav/uploads}).
         */
        String stagingPrefix();

        /**
         * Local directory (dev) or shared OpenShift RWX PVC mount storing in-progress upload chunks.
         */
        String stagingDir();

        /**
         * Maximum size in bytes of a single uploaded chunk ({@code PUT}).
         */
        long maxChunkBytes();

        /**
         * Maximum total assembled size in bytes allowed for a chunked transfer.
         */
        long maxTotalBytes();

        /**
         * Time-to-live in minutes before an incomplete/abandoned staging transfer is purged.
         */
        int ttlMinutes();

        /**
         * Maximum number of concurrent active chunk transfers allowed per user.
         */
        int maxActivePerUser();
    }

    interface FileSystemConfig {
        /**
         * Root directory on local disk for the {@code filesystem} sandbox ("speeltuin") backend.
         */
        String rootDir();

        boolean readOnly();
    }

    interface FileNetConfig {
        /**
         * Target multi-environment profile (Z1, O1, T1, A1, C1, P1, T2, A2, P2).
         */
        String env();

        Optional<String> configFile();

        /**
         * FileNet folder exposed as gateway root {@code "/"}.
         */
        String rootFolder();

        String defaultDocumentClass();

        /**
         * When {@code true} and the authenticated {@code GatewayPrincipal} carries a verified Keycloak
         * OIDC Bearer JWT, authenticates against FileNet P8 CPE using {@code OpenTokenCredentials}.
         */
        boolean propagateOidcToken();

        /**
         * Optional HTTP custom header name passed to {@code OpenTokenCredentials}.
         */
        Optional<String> oidcTokenHeader();

        /**
         * Optional dedicated {@code cpe-oidc} WSI endpoint URI used when propagating OIDC tokens.
         */
        Optional<String> oidcUri();

        /**
         * When {@code false} (default), uses unfetched {@code Domain}/{@code ObjectStore} references
         * to eliminate 2 extra remote SOAP round-trips per request.
         */
        boolean eagerFetchObjectStore();

        /**
         * Enables IBM FileNet P8 native Content-Based Retrieval ({@code CONTAINS(d.*, '...')}).
         */
        boolean cbrEnabled();

        /**
         * Short-TTL (in seconds) for read-only JAAS {@code Subject} caching in {@code FNClient}.
         */
        int subjectCacheTtlSeconds();

        /**
         * Default page size for FileNet P8 CPE collection and query pagination.
         */
        int defaultPageSize();

        /**
         * Short-TTL (in seconds) for per-user read-only folder path-to-ID cache in {@code FNClient}.
         */
        int folderCacheTtlSeconds();

        /**
         * Short-TTL (in seconds) for per-user read-only {@code DavNode} metadata cache in {@code FNClient}.
         */
        int nodeCacheTtlSeconds();
    }

    interface StateConfig {
        /**
         * Active App State Store backend: {@code filesystem} (dev) or {@code postgresql} (multi-pod prod).
         */
        String backend();

        /**
         * Local directory for the {@code filesystem} App State Store backend.
         */
        String filesystemDir();

        PostgresStateConfig postgres();
    }

    interface PostgresStateConfig {
        Optional<String> jdbcUrl();

        Optional<String> username();

        Optional<String> password();

        boolean autoCreateSchema();

        int maxPoolSize();

        int minIdle();

        long connectionTimeoutMs();

        long idleTimeoutMs();

        long maxLifetimeMs();
    }

    interface ClusterConfig {
        /**
         * Multi-pod WebDAV/WOPI lock store backend: {@code auto}, {@code memory}, or {@code postgresql}.
         */
        String lockBackend();

        /**
         * Multi-pod OIDC browser session &amp; CSRF state store backend: {@code auto}, {@code memory}, or {@code postgresql}.
         */
        String sessionBackend();
    }

    interface ConcurrencyConfig {
        /**
         * Upper bound on simultaneous blocking ECM/database backend calls executed on virtual threads per pod.
         */
        int maxConcurrentBackendCalls();

        /**
         * Maximum wait time in milliseconds to acquire a backend bulkhead permit before returning {@code 503}.
         */
        long acquireTimeoutMs();

        /**
         * Maximum seconds to wait for in-flight virtual-thread requests to drain during pod shutdown ({@code SIGTERM}).
         */
        int shutdownDrainSeconds();
    }

    interface ODataConfig {
        /**
         * Enables the OASIS OData v4 &amp; Microsoft Graph Files/Folders API ({@code /graph/v1.0/*}).
         */
        boolean enabled();

        /**
         * Enables the SharePoint 2013/2016/Online legacy REST compatibility facade ({@code /_api/web/*}).
         */
        boolean sharepointCompatEnabled();

        /**
         * Default Microsoft Graph drive identifier.
         */
        String defaultDriveId();

        /**
         * Display name exposed for the default document library / drive.
         */
        String defaultDriveName();

        /**
         * Maximum items returned per OData v4 page ({@code $top} upper bound).
         */
        int maxPageSize();

        /**
         * Maximum total file size in bytes accepted by a resumable {@code createUploadSession}.
         */
        long maxUploadSessionBytes();
    }

    interface RbacConfig {
        /**
         * Enforces capability-based RBAC checks on WebDAV, REST, OData/Graph, and WOPI operations.
         */
        boolean enforce();

        /**
         * When {@code true} and {@link #enforce()} is enabled, paths without any configured ACL deny access.
         */
        boolean denyByDefault();
    }
}
