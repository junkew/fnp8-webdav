package nl.ecm.gateway.core.config;

import java.util.List;
import java.util.Optional;

import io.smallrye.config.ConfigMapping;
import io.smallrye.config.WithDefault;
import nl.ecm.gateway.core.domain.VersioningPolicy;

/**
 * Unified, backend-agnostic configuration for the ECM WebDAV &amp; WOPI Gateway.
 *
 * <p>Fail-safe production defaults are enforced: HTTPS is required by default, TLS verification
 * is enabled, and insecure development modes are disabled unless explicitly enabled in {@code %dev}/{@code %test}.
 */
@ConfigMapping(prefix = "gateway")
public interface GatewayConfig {

    /**
     * Active ECM storage backend name discovered via CDI {@code Instance<DavRepository>}:
     * {@code memory}, {@code filesystem}, {@code filenet} (or future plugins such as {@code opentext}).
     */
    @WithDefault("memory")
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

    OpenSearchConfig opensearch();

    interface VersioningConfig {
        @WithDefault("MINOR_ON_PUT")
        VersioningPolicy policy();

        /**
         * Whether clean {@code UNLOCK} / {@code CHECKIN} produces a released Major version.
         */
        @WithDefault("true")
        boolean checkinAsMajorVersion();
    }

    interface VisibilityConfig {
        /**
         * Hides OS metadata junk files ({@code .DS_Store}, {@code ._*}, {@code Thumbs.db}, {@code desktop.ini}).
         */
        @WithDefault("true")
        boolean hideOsJunkFiles();

        /**
         * Hides ECM folders/nodes whose {@link #hiddenPropertyName()} evaluates to {@code true}
         * (e.g. FileNet {@code IsHiddenContainer=true} on {@code CodeModules}).
         */
        @WithDefault("true")
        boolean hideHiddenContainers();

        @WithDefault("IsHiddenContainer")
        String hiddenPropertyName();

        /**
         * Comma-separated repository paths hidden from regular users (e.g. {@code /CodeModules,/Preferences,/ClbTeamspaces}).
         */
        @WithDefault("/CodeModules,/Preferences,/ClbTeamspaces")
        List<String> hiddenPaths();

        /**
         * Roles or LDAP/ISVD groups allowed to see hidden folders/containers.
         */
        @WithDefault("admin,fnp8-admin")
        List<String> bypassRoles();
    }

    interface SecurityConfig {
        /**
         * Requires HTTPS (or {@code X-Forwarded-Proto: https} when {@link #trustForwardedHeaders()} is enabled).
         * Defaults to {@code true} for production safety; override to {@code false} only in {@code %dev}/{@code %test}.
         */
        @WithDefault("true")
        boolean requireHttps();

        /**
         * Guards against accidentally deploying development-only modes ({@code service-account},
         * {@code dev-users}, {@code hybrid}, trust-all TLS, default dev secrets) into production.
         */
        @WithDefault("false")
        boolean allowInsecureDevModes();

        /**
         * Whether {@code X-Forwarded-Proto} and {@code X-Forwarded-For} headers from a trusted reverse proxy
         * or OpenShift/MicroShift Route may be honored. Defaults to {@code false} to prevent header spoofing.
         */
        @WithDefault("false")
        boolean trustForwardedHeaders();

        /**
         * Enables per-IP rate limiting ({@code 429 Too Many Requests}) and burst abuse detection.
         */
        @WithDefault("true")
        boolean rateLimitEnabled();

        /**
         * Maximum WebDAV/REST metadata read requests ({@code PROPFIND}, {@code HEAD}, {@code OPTIONS},
         * {@code REPORT}, {@code desktop.ini}, search/tree queries) per minute per client IP.
         * Intentionally high to accommodate Windows Explorer crawls and corporate NAT proxies.
         */
        @WithDefault("5000")
        int rateLimitReadRequestsPerMinute();

        /**
         * Default maximum binary document content downloads per minute per user (DLP protection
         * against mass document exfiltration/scraping). Overridden per role/AD-ISVD group via
         * {@code RoleDefinition.contentDownloadRateLimitPerMin()}.
         */
        @WithDefault("120")
        int rateLimitContentDownloadRequestsPerMinute();

        /**
         * Maximum general write requests ({@code PUT}, {@code POST}, {@code DELETE}, {@code MKCOL},
         * {@code MOVE}, {@code COPY}, {@code LOCK}, {@code PROPPATCH}) per minute per client IP.
         */
        @WithDefault("600")
        int rateLimitRequestsPerMinute();

        /**
         * Stricter limit per minute per client IP for auth/OIDC/token/policy endpoints.
         */
        @WithDefault("60")
        int rateLimitAuthRequestsPerMinute();

        /**
         * Number of {@code 401}/{@code 403} responses from a single IP within 60s before raising
         * a {@code SECURITY_ALERT} ({@code AUTH_FAILURE_SPIKE}) toward Loki/OTel.
         */
        @WithDefault("10")
        int authFailureAlertThreshold();

        /**
         * Maximum size in bytes for buffered WebDAV XML request bodies ({@code PROPFIND}, {@code PROPPATCH},
         * {@code LOCK}, {@code REPORT}) — protects against XML memory DoS without affecting streamed {@code PUT} uploads.
         */
        @WithDefault("262144")
        int maxXmlBodyBytes();

        /**
         * Maximum number of entries returned in a single {@code PROPFIND} response (anti-amplification cap).
         */
        @WithDefault("1000")
        int maxPropfindEntries();

        /**
         * Whether {@code PROPFIND Depth: infinity} is permitted (RFC 4918 §9.1 recommends rejecting it with 403).
         */
        @WithDefault("false")
        boolean allowInfinityPropfind();
    }

    interface AuditConfig {
        @WithDefault("true")
        boolean enabled();

        @WithDefault("true")
        boolean logXmlBodies();

        @WithDefault("16384")
        int maxXmlLogBytes();
    }

    interface WebDavConfig {
        /**
         * WebDAV authentication mode: {@code basic-passthrough} (prod default) or {@code service-account} (dev only).
         */
        @WithDefault("basic-passthrough")
        String authMode();

        @WithDefault("ECM Gateway WebDAV")
        String basicRealm();

        /**
         * Enables Microsoft WebDAV Mini-Redirector / Office compatibility headers ({@code MS-Author-Via: DAV}, Win32 props).
         */
        @WithDefault("true")
        boolean msWdvmeEnabled();
    }

    interface FileSystemConfig {
        /**
         * Root directory on local disk for the {@code filesystem} sandbox ("speeltuin") backend.
         */
        @WithDefault("./sandbox-data")
        String rootDir();

        @WithDefault("false")
        boolean readOnly();
    }

    interface FileNetConfig {
        /**
         * Target multi-environment profile (Z1, O1, T1, A1, C1, P1, T2, A2, P2).
         */
        @WithDefault("T1")
        String env();

        Optional<String> configFile();

        /**
         * FileNet folder exposed as gateway root {@code "/"}.
         */
        @WithDefault("/")
        String rootFolder();

        @WithDefault("Document")
        String defaultDocumentClass();

        /**
         * When {@code true} and the authenticated {@code GatewayPrincipal} carries a verified Keycloak
         * OIDC Bearer JWT, authenticates against FileNet P8 CPE using {@code OpenTokenCredentials} in
         * the real end-user context without ever handling or storing a user password in the gateway.
         */
        @WithDefault("true")
        boolean propagateOidcToken();

        /**
         * Optional HTTP custom header name passed to {@code OpenTokenCredentials} when connecting to
         * {@code cpe-oidc} (for example {@code Authorization} or empty for default CPE OpenToken handling).
         */
        Optional<String> oidcTokenHeader();

        /**
         * Optional dedicated {@code cpe-oidc} WSI endpoint URI used when propagating OIDC tokens.
         * Falls back to the configured environment URI when omitted.
         */
        Optional<String> oidcUri();

        /**
         * When {@code false} (default), uses unfetched {@code Factory.Domain.getInstance} +
         * {@code Factory.ObjectStore.getInstance} references to eliminate 2 extra remote SOAP
         * round-trips per WebDAV/REST request. Set {@code true} only for diagnostics or eager login checks.
         */
        @WithDefault("false")
        boolean eagerFetchObjectStore();

        /**
         * Enables IBM FileNet P8 native Content-Based Retrieval ({@code CONTAINS(d.*, '...')})
         * backed by CPE's OpenSearch/Elasticsearch CBR cluster in {@code FileNetSearchAdapter}.
         */
        @WithDefault("false")
        boolean cbrEnabled();

        /**
         * Short-TTL (in seconds) for read-only JAAS {@code Subject} caching in {@code FNClient}.
         * Set to {@code 0} to disable Subject caching. Evicted immediately on authentication failure.
         */
        @WithDefault("120")
        int subjectCacheTtlSeconds();

        /**
         * Default page size for FileNet P8 CPE collection and query pagination.
         */
        @WithDefault("200")
        int defaultPageSize();

        /**
         * Short-TTL (in seconds) for per-user read-only folder path-to-ID cache in {@code FNClient}.
         * Set to {@code 0} to disable. Invalidated immediately on folder mutations.
         */
        @WithDefault("30")
        int folderCacheTtlSeconds();

        /**
         * Short-TTL (in seconds) for per-user read-only {@code DavNode} metadata cache in {@code FNClient}.
         * Eliminates redundant {@code HEAD}/{@code LOCK} round-trips right after {@code PUT}.
         * Set to {@code 0} to disable. Invalidated immediately on writes.
         */
        @WithDefault("5")
        int nodeCacheTtlSeconds();
    }

    interface StateConfig {
        /**
         * Active App State Store backend for configurable roles, node ACLs, user favorites, and
         * subscriptions: {@code filesystem} (fast local dev default) or {@code postgresql} (MicroShift/prod).
         */
        @WithDefault("filesystem")
        String backend();

        /**
         * Local directory for the {@code filesystem} App State Store backend.
         */
        @WithDefault("./sandbox-state")
        String filesystemDir();

        PostgresStateConfig postgres();
    }

    interface PostgresStateConfig {
        /**
         * JDBC connection URL for the MicroShift/OpenShift PostgreSQL instance, e.g.
         * {@code jdbc:postgresql://postgres.example.internal:5432/ecmgateway}.
         */
        Optional<String> jdbcUrl();

        Optional<String> username();

        Optional<String> password();

        /**
         * Automatically applies idempotent versioned schema migrations ({@code ecm_schema_migrations})
         * for roles, ACLs, favorites, subscriptions, distributed locks, and OIDC sessions on first use.
         */
        @WithDefault("true")
        boolean autoCreateSchema();

        @WithDefault("20")
        int maxPoolSize();

        @WithDefault("2")
        int minIdle();

        @WithDefault("10000")
        long connectionTimeoutMs();

        @WithDefault("300000")
        long idleTimeoutMs();

        @WithDefault("1800000")
        long maxLifetimeMs();
    }

    interface ClusterConfig {
        /**
         * Multi-pod WebDAV/WOPI lock store backend: {@code auto} (uses {@code postgresql} when
         * {@code gateway.state.backend=postgresql}, otherwise {@code memory}), {@code memory}, or {@code postgresql}.
         */
        @WithDefault("auto")
        String lockBackend();

        /**
         * Multi-pod OIDC browser session &amp; CSRF state store backend: {@code auto} (uses {@code postgresql}
         * when {@code gateway.state.backend=postgresql}, otherwise {@code memory}), {@code memory}, or {@code postgresql}.
         */
        @WithDefault("auto")
        String sessionBackend();
    }

    interface ConcurrencyConfig {
        /**
         * Upper bound on simultaneous blocking ECM/database backend calls executed on virtual threads
         * per pod (bulkhead protection for IBM FileNet CPE and PostgreSQL). Set {@code <= 0} to disable.
         */
        @WithDefault("128")
        int maxConcurrentBackendCalls();

        /**
         * Maximum wait time in milliseconds to acquire a backend bulkhead permit before returning {@code 503}.
         */
        @WithDefault("5000")
        long acquireTimeoutMs();

        /**
         * Maximum seconds to wait for in-flight virtual-thread requests to drain during pod shutdown ({@code SIGTERM}).
         */
        @WithDefault("15")
        int shutdownDrainSeconds();
    }

    interface OpenSearchConfig {
        /**
         * Enables OpenSearch full-text + metadata search and FileNet/Gateway indexing.
         */
        @WithDefault("false")
        boolean enabled();

        /**
         * OpenSearch HTTPS endpoint URL (e.g. {@code https://localhost:9200}).
         */
        @WithDefault("https://localhost:9200")
        String url();

        /**
         * Target OpenSearch index name (matched by {@code ecm-documents*} DLS/FLS rules in {@code roles.yml}).
         */
        @WithDefault("ecm-documents")
        String indexName();

        /**
         * Service-account username for indexing and non-OIDC queries.
         */
        @WithDefault("admin")
        String username();

        /**
         * Service-account password (falls back to {@code .env.opensearch} in dev when omitted).
         */
        Optional<String> password();

        /**
         * Optional PEM Root CA certificate file used to verify OpenSearch HTTPS TLS.
         */
        Optional<String> caCertFile();

        /**
         * Maximum document byte size read for full-text extraction during indexing.
         */
        @WithDefault("10485760")
        long maxTextExtractBytes();

        /**
         * Number of OpenSearch index replicas on index creation ({@code -1} = auto: {@code 1} in
         * production for HA resilience, {@code 0} in single-node dev/test).
         */
        @WithDefault("-1")
        int replicas();

        /**
         * Optional URL of an isolated external Apache Tika Server sidecar (e.g. {@code http://tika:9998})
         * for legacy binary formats ({@code .doc}, {@code .xls}, {@code .ppt}, {@code .msg}, OCR).
         * Left empty by default so the gateway JVM stays lean with PDFBox + StAX.
         */
        Optional<String> tikaUrl();
    }

    interface RbacConfig {
        /**
         * Enforces capability-based RBAC checks on WebDAV and WOPI operations whenever an ACL is
         * configured on the target hierarchy (or strictly deny-by-default when {@link #denyByDefault()} is true).
         */
        @WithDefault("false")
        boolean enforce();

        /**
         * When {@code true} and {@link #enforce()} is enabled, paths without any configured ACL
         * deny access unless a matching role grants the required capability.
         */
        @WithDefault("false")
        boolean denyByDefault();
    }
}
