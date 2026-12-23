package nl.ecm.gateway.backend.filenet;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.stream.Stream;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.Subject;

import com.filenet.api.authentication.OpenTokenCredentials;
import com.filenet.api.collection.EngineCollection;
import com.filenet.api.collection.IndependentObjectSet;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.core.Connection;
import com.filenet.api.core.Domain;
import com.filenet.api.core.Factory;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.core.ReferentialContainmentRelationship;
import com.filenet.api.core.UpdatingBatch;
import com.filenet.api.exception.EngineRuntimeException;
import com.filenet.api.exception.ExceptionCode;
import com.filenet.api.property.FilterElement;
import com.filenet.api.property.PropertyFilter;
import com.filenet.api.query.SearchSQL;
import com.filenet.api.query.SearchScope;
import com.filenet.api.util.Id;
import com.filenet.api.util.UserContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Central IBM FileNet P8 5.7 ({@code Jace.jar}) client facade implementing JACE best practices:
 * <ul>
 *   <li>Thread-safe, per-URI {@link Connection} reuse.</li>
 *   <li>Short-TTL, read-only, invalidatable JAAS {@link Subject} cache keyed by credential digest
 *       (multi-pod safe, automatically evicted on {@code E_NOT_AUTHENTICATED}).</li>
 *   <li>Strict thread-local {@link UserContext} push/pop scoping via {@link AuthenticatedScope}.</li>
 *   <li>Unfetched {@code getInstance()} {@link Domain}/{@link ObjectStore} stubs by default to
 *       avoid extra SOAP round-trips.</li>
 *   <li>Atomic {@link UpdatingBatch} helpers, targeted {@link PropertyFilter} presets, indexed
 *       {@link ReferentialContainmentRelationship} lookup, and typed {@link EngineCollection} streams.</li>
 * </ul>
 */
@ApplicationScoped
public class FNClient {

    private static final Logger LOG = LoggerFactory.getLogger(FNClient.class);
    private static final String JAAS_PROP = "java.security.auth.login.config";
    private static final int MAX_SUBJECT_CACHE_ENTRIES = 512;
    private static final int MAX_METADATA_CACHE_ENTRIES = 2048;
    private static final int DEFAULT_SUBJECT_CACHE_TTL_SECONDS = 120;
    private static final int DEFAULT_FOLDER_CACHE_TTL_SECONDS = 30;
    private static final int DEFAULT_NODE_CACHE_TTL_SECONDS = 5;
    private static final int DEFAULT_PAGE_SIZE = 200;

    private static final PropertyFilter FOLDER_NAV_FILTER = buildIncludeFilter(
            0, "Id", "FolderName", "PathName"
    );
    private static final PropertyFilter DOCUMENT_DELETE_FILTER = buildIncludeFilter(
            1, "Id", "VersionSeries"
    );
    private static final PropertyFilter DOCUMENT_TITLE_FILTER = buildIncludeFilter(
            0, "Id", "DocumentTitle"
    );
    private static final PropertyFilter RCR_LOOKUP_FILTER = buildIncludeFilter(
            1, "Id", "ContainmentName", "Head"
    );

    @Inject
    GatewayConfig gatewayConfig;

    private final ConcurrentHashMap<String, Connection> connectionCache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, CachedSubject> subjectCache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, CachedValue<Id>> folderIdCache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, CachedValue<DavNode>> nodeCache = new ConcurrentHashMap<>();

    private volatile FileNetEnvironmentConfig envConfig;
    private volatile boolean sslInitialized;

    public FileNetEnvironmentConfig environmentConfig() {
        FileNetEnvironmentConfig cfg = envConfig;
        if (cfg == null) {
            synchronized (this) {
                cfg = envConfig;
                if (cfg == null) {
                    cfg = FileNetEnvironmentConfig.load(
                            gatewayConfig.filenet().env(),
                            gatewayConfig.filenet().configFile().orElse(null)
                    );
                    envConfig = cfg;
                    LOG.info("Loaded FileNet environment profile: {}", cfg);
                }
            }
        }
        return cfg;
    }

    /**
     * Returns a shared, thread-safe {@link Connection} for the given WSI URI.
     */
    public Connection getConnection(String uri) {
        return connectionCache.computeIfAbsent(uri, Factory.Connection::getConnection);
    }

    /**
     * Executes a FileNet action within a strictly scoped {@link UserContext}, evicting any cached
     * {@link Subject} if CPE rejects credentials with {@code E_NOT_AUTHENTICATED}.
     */
    public <T> T execute(GatewayPrincipal principal, Function<ObjectStore, T> action) {
        AuthenticatedScope scope = openScope(principal);
        try {
            return action.apply(scope.objectStore());
        } catch (RuntimeException e) {
            if (isNotAuthenticated(e) && scope.subjectCacheKey() != null) {
                subjectCache.remove(scope.subjectCacheKey());
            }
            throw mapFileNetException(e);
        } finally {
            scope.close();
        }
    }

    /**
     * Executes multiple FileNet mutations atomically in a single {@link UpdatingBatch} round-trip.
     */
    public void executeBatch(
            GatewayPrincipal principal,
            RefreshMode refreshMode,
            BiConsumer<ObjectStore, UpdatingBatch> batchAction
    ) {
        execute(principal, os -> {
            UpdatingBatch batch = createUpdatingBatch(os, refreshMode);
            batchAction.accept(os, batch);
            if (batch.hasPendingExecute()) {
                batch.updateBatch();
            }
            return null;
        });
    }

    /**
     * Creates an {@link UpdatingBatch} using an unfetched {@link Domain} handle from the active
     * {@link ObjectStore}'s {@link Connection} (zero extra SOAP round-trips).
     */
    public UpdatingBatch createUpdatingBatch(ObjectStore os, RefreshMode refreshMode) {
        Domain domain = Factory.Domain.getInstance(os.getConnection(), null);
        return UpdatingBatch.createUpdatingBatchInstance(domain, refreshMode);
    }

    /**
     * Opens an {@link AuthenticatedScope} bound to the current thread's {@link UserContext}.
     * Callers must always close the returned scope (e.g. in {@code try-with-resources} or stream close hook).
     */
    public AuthenticatedScope openScope(GatewayPrincipal principal) {
        FileNetEnvironmentConfig cfg = environmentConfig();
        boolean useOidcToken = shouldPropagateOidcToken(principal);
        boolean passthrough = !useOidcToken && principal != null && principal.isBasicPassthrough();
        cfg.validateForConnection(!passthrough && !useOidcToken);

        configureJaasAndSsl(cfg);

        String targetUri = (useOidcToken && gatewayConfig != null && gatewayConfig.filenet().oidcUri().isPresent())
                ? FileNetEnvironmentConfig.normalizeWsiUri(gatewayConfig.filenet().oidcUri().get())
                : cfg.uri();

        Connection connection = getConnection(targetUri);
        ResolvedSubject resolved = resolveSubject(connection, cfg, targetUri, principal, useOidcToken, passthrough);

        UserContext uc = UserContext.get();
        uc.pushSubject(resolved.subject());
        try {
            boolean eager = gatewayConfig != null && gatewayConfig.filenet().eagerFetchObjectStore();
            Domain domain = eager
                    ? Factory.Domain.fetchInstance(connection, null, null)
                    : Factory.Domain.getInstance(connection, null);
            ObjectStore os = eager
                    ? Factory.ObjectStore.fetchInstance(domain, cfg.objectStoreName(), null)
                    : Factory.ObjectStore.getInstance(domain, cfg.objectStoreName());
            return new AuthenticatedScope(os, resolved.cacheKey());
        } catch (RuntimeException e) {
            uc.popSubject();
            if (isNotAuthenticated(e) && resolved.cacheKey() != null) {
                subjectCache.remove(resolved.cacheKey());
            }
            throw mapFileNetException(e);
        }
    }

    /**
     * Lightweight readiness check for Kubernetes/OpenShift {@code /q/health/ready} when the
     * {@code filenet} backend is active. Uses {@code fetchInstance} to confirm live CPE connectivity.
     */
    public boolean probeReadiness() {
        try {
            FileNetEnvironmentConfig cfg = environmentConfig();
            if (cfg.uri() == null || cfg.uri().isBlank() || cfg.objectStoreName() == null || cfg.objectStoreName().isBlank()) {
                return false;
            }
            if (cfg.username() == null || cfg.username().isBlank() || cfg.password() == null || cfg.password().isBlank()) {
                return true;
            }
            configureJaasAndSsl(cfg);
            Connection connection = getConnection(cfg.uri());
            Subject subject = UserContext.createSubject(connection, cfg.username(), cfg.password(), cfg.stanza());
            UserContext uc = UserContext.get();
            uc.pushSubject(subject);
            try {
                Domain domain = Factory.Domain.fetchInstance(connection, null, null);
                Factory.ObjectStore.fetchInstance(domain, cfg.objectStoreName(), null);
                return true;
            } finally {
                uc.popSubject();
            }
        } catch (Exception e) {
            LOG.warn("FileNet CPE readiness probe failed: {}", e.getMessage());
            return false;
        }
    }

    public boolean shouldPropagateOidcToken(GatewayPrincipal principal) {
        boolean enabled = gatewayConfig == null || gatewayConfig.filenet().propagateOidcToken();
        return enabled
                && principal != null
                && principal.isKeycloakOidc()
                && principal.bearerToken() != null
                && !principal.bearerToken().isBlank();
    }

    public Subject createOidcTokenSubject(GatewayPrincipal principal) {
        String customHeader = (gatewayConfig != null && gatewayConfig.filenet().oidcTokenHeader().isPresent())
                ? gatewayConfig.filenet().oidcTokenHeader().get().trim()
                : null;
        String token = principal.bearerToken().trim();
        OpenTokenCredentials creds;
        if (customHeader != null && !customHeader.isEmpty()) {
            String headerValue = "Authorization".equalsIgnoreCase(customHeader)
                    && !token.regionMatches(true, 0, "Bearer ", 0, 7)
                    ? "Bearer " + token
                    : token;
            creds = new OpenTokenCredentials(principal.userId(), headerValue, null, customHeader);
        } else {
            creds = new OpenTokenCredentials(principal.userId(), token, null);
        }
        Subject subject = new Subject();
        subject.getPrivateCredentials().add(creds);
        LOG.debug("Created passwordless FileNet CPE OpenTokenCredentials Subject for user='{}' (customHeader={})",
                principal.userId(), customHeader == null ? "default" : customHeader);
        return subject;
    }

    /**
     * Indexed server-side lookup for a single {@link ReferentialContainmentRelationship} inside
     * {@code parentFolderId} by exact {@code ContainmentName}, avoiding full folder containment scans.
     */
    public Optional<ReferentialContainmentRelationship> findRcr(
            ObjectStore os,
            Id parentFolderId,
            String containmentName
    ) {
        if (parentFolderId == null || containmentName == null || containmentName.isBlank()) {
            return Optional.empty();
        }
        String sqlText = "SELECT TOP 1 Id, ContainmentName, Head "
                + "FROM ReferentialContainmentRelationship "
                + "WHERE Tail = Object(" + parentFolderId + ") "
                + "AND ContainmentName = '" + escapeSqlLiteral(containmentName) + "'";
        SearchSQL sql = new SearchSQL(sqlText);
        SearchScope scope = new SearchScope(os);
        IndependentObjectSet results = scope.fetchObjects(sql, 1, RCR_LOOKUP_FILTER, Boolean.FALSE);
        return stream(results, ReferentialContainmentRelationship.class).findFirst();
    }

    public int defaultPageSize() {
        if (gatewayConfig != null && gatewayConfig.filenet() != null) {
            return Math.max(10, gatewayConfig.filenet().defaultPageSize());
        }
        return DEFAULT_PAGE_SIZE;
    }

    /**
     * Clears {@link Connection}, {@link Subject}, folder-ID, and node metadata caches.
     */
    public void clearCaches() {
        subjectCache.clear();
        connectionCache.clear();
        folderIdCache.clear();
        nodeCache.clear();
    }

    /**
     * Evicts all cached {@link Subject} entries.
     */
    public void invalidateSubjectCache() {
        subjectCache.clear();
    }

    // --- Per-principal short-TTL read-only metadata caches (multi-pod & ACL safe) ---

    public Optional<Id> getCachedFolderId(GatewayPrincipal principal, String fileNetFolderPath) {
        long ttlMs = folderCacheTtlMs();
        if (ttlMs <= 0 || fileNetFolderPath == null) {
            return Optional.empty();
        }
        String key = metadataCacheKey(principal, fileNetFolderPath);
        CachedValue<Id> entry = folderIdCache.get(key);
        if (entry != null && entry.expiresAtMs() > System.currentTimeMillis()) {
            return Optional.of(entry.value());
        }
        if (entry != null) {
            folderIdCache.remove(key, entry);
        }
        return Optional.empty();
    }

    public void putCachedFolderId(GatewayPrincipal principal, String fileNetFolderPath, Id folderId) {
        long ttlMs = folderCacheTtlMs();
        if (ttlMs <= 0 || fileNetFolderPath == null || folderId == null) {
            return;
        }
        long now = System.currentTimeMillis();
        putBounded(folderIdCache, metadataCacheKey(principal, fileNetFolderPath), folderId, now + ttlMs, now);
    }

    public Optional<DavNode> getCachedNode(GatewayPrincipal principal, DavPath path) {
        long ttlMs = nodeCacheTtlMs();
        if (ttlMs <= 0 || path == null) {
            return Optional.empty();
        }
        String key = metadataCacheKey(principal, path.value());
        CachedValue<DavNode> entry = nodeCache.get(key);
        if (entry != null && entry.expiresAtMs() > System.currentTimeMillis()) {
            return Optional.of(entry.value());
        }
        if (entry != null) {
            nodeCache.remove(key, entry);
        }
        return Optional.empty();
    }

    public void putCachedNode(GatewayPrincipal principal, DavPath path, DavNode node) {
        long ttlMs = nodeCacheTtlMs();
        if (ttlMs <= 0 || path == null || node == null) {
            return;
        }
        long now = System.currentTimeMillis();
        putBounded(nodeCache, metadataCacheKey(principal, path.value()), node, now + ttlMs, now);
    }

    /**
     * Invalidates cached folder-ID and node entries for {@code path} (and any descendants when a
     * folder is deleted or moved) across all principals on this pod.
     */
    public void invalidatePath(DavPath davPath, String fileNetPath) {
        if (davPath != null) {
            String suffix = "|" + davPath.value();
            String prefix = suffix + "/";
            nodeCache.keySet().removeIf(k -> k.endsWith(suffix) || k.contains(prefix));
        }
        if (fileNetPath != null) {
            String fnSuffix = "|" + fileNetPath;
            String fnPrefix = fnSuffix + "/";
            folderIdCache.keySet().removeIf(k -> k.endsWith(fnSuffix) || k.contains(fnPrefix));
        }
    }

    int connectionCacheSize() {
        return connectionCache.size();
    }

    int subjectCacheSize() {
        return subjectCache.size();
    }

    int folderIdCacheSize() {
        return folderIdCache.size();
    }

    int nodeCacheSize() {
        return nodeCache.size();
    }

    private static String metadataCacheKey(GatewayPrincipal principal, String path) {
        String user = principal == null ? "service" : principal.userId();
        return user + "|" + path;
    }

    private static <V> void putBounded(
            ConcurrentHashMap<String, CachedValue<V>> cache,
            String key,
            V value,
            long expiresAtMs,
            long now
    ) {
        if (cache.size() >= MAX_METADATA_CACHE_ENTRIES) {
            for (Map.Entry<String, CachedValue<V>> entry : cache.entrySet()) {
                if (entry.getValue().expiresAtMs() <= now) {
                    cache.remove(entry.getKey(), entry.getValue());
                }
            }
            if (cache.size() >= MAX_METADATA_CACHE_ENTRIES) {
                cache.clear();
            }
        }
        cache.put(key, new CachedValue<>(value, expiresAtMs));
    }

    private long folderCacheTtlMs() {
        int seconds = (gatewayConfig != null && gatewayConfig.filenet() != null)
                ? gatewayConfig.filenet().folderCacheTtlSeconds()
                : DEFAULT_FOLDER_CACHE_TTL_SECONDS;
        return seconds <= 0 ? 0L : seconds * 1000L;
    }

    private long nodeCacheTtlMs() {
        int seconds = (gatewayConfig != null && gatewayConfig.filenet() != null)
                ? gatewayConfig.filenet().nodeCacheTtlSeconds()
                : DEFAULT_NODE_CACHE_TTL_SECONDS;
        return seconds <= 0 ? 0L : seconds * 1000L;
    }

    // --- PropertyFilter presets ---

    public static PropertyFilter folderNavigationFilter() {
        return FOLDER_NAV_FILTER;
    }

    public static PropertyFilter documentDeleteFilter() {
        return DOCUMENT_DELETE_FILTER;
    }

    public static PropertyFilter documentTitleFilter() {
        return DOCUMENT_TITLE_FILTER;
    }

    public static PropertyFilter rcrLookupFilter() {
        return RCR_LOOKUP_FILTER;
    }

    /**
     * Builds a {@link PropertyFilter} including the requested symbolic property names using the
     * non-deprecated 5-arg {@link FilterElement} constructor.
     */
    public static PropertyFilter buildIncludeFilter(int maxRecursion, String... propertyNames) {
        PropertyFilter pf = new PropertyFilter();
        pf.setMaxRecursion(maxRecursion);
        for (String prop : propertyNames) {
            pf.addIncludeProperty(new FilterElement(maxRecursion, null, Boolean.TRUE, prop, null));
        }
        return pf;
    }

    // --- EngineCollection helpers ---

    public static <T> List<T> toList(EngineCollection collection, Class<T> elementType) {
        if (collection == null) {
            return List.of();
        }
        List<T> items = new ArrayList<>();
        Iterator<?> it = collection.iterator();
        while (it.hasNext()) {
            Object next = it.next();
            if (elementType.isInstance(next)) {
                items.add(elementType.cast(next));
            }
        }
        return items;
    }

    public static <T> Stream<T> stream(EngineCollection collection, Class<T> elementType) {
        return toList(collection, elementType).stream();
    }

    public static String escapeSqlLiteral(String value) {
        return value == null ? "" : value.replace("'", "''");
    }

    // --- Exception helpers ---

    public static boolean isNotFound(Throwable t) {
        return hasExceptionCode(t, ExceptionCode.E_OBJECT_NOT_FOUND, "E_OBJECT_NOT_FOUND");
    }

    public static boolean isNotAuthenticated(Throwable t) {
        return hasExceptionCode(t, ExceptionCode.E_NOT_AUTHENTICATED, "E_NOT_AUTHENTICATED");
    }

    private static boolean hasExceptionCode(Throwable t, ExceptionCode expected, String expectedKey) {
        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof EngineRuntimeException ere) {
                ExceptionCode code = ere.getExceptionCode();
                if (code == expected || (code != null && expectedKey.equals(code.getKey()))) {
                    return true;
                }
            }
            cur = cur.getCause();
        }
        return false;
    }

    public static DavException mapFileNetException(RuntimeException e) {
        if (e instanceof DavException dav) {
            return dav;
        }
        if (e instanceof EngineRuntimeException ere && ere.getExceptionCode() != null) {
            ExceptionCode code = ere.getExceptionCode();
            String key = code.getKey();
            if (code == ExceptionCode.E_OBJECT_NOT_FOUND || "E_OBJECT_NOT_FOUND".equals(key)) {
                return DavException.notFound(ere.getMessage());
            }
            if (code == ExceptionCode.E_NOT_AUTHENTICATED || "E_NOT_AUTHENTICATED".equals(key)) {
                return DavException.unauthorized(ere.getMessage());
            }
            if (code == ExceptionCode.E_ACCESS_DENIED || "E_ACCESS_DENIED".equals(key)) {
                return DavException.forbidden(ere.getMessage());
            }
            if (code == ExceptionCode.E_NOT_UNIQUE || "E_NOT_UNIQUE".equals(key)) {
                return DavException.conflict(ere.getMessage());
            }
        }
        String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        return DavException.internalError("FileNet error: " + msg, e);
    }

    // --- Internal subject cache & SSL/JAAS setup ---

    private ResolvedSubject resolveSubject(
            Connection connection,
            FileNetEnvironmentConfig cfg,
            String targetUri,
            GatewayPrincipal principal,
            boolean useOidcToken,
            boolean passthrough
    ) {
        long ttlMs = subjectCacheTtlMs();
        String user = useOidcToken
                ? principal.userId()
                : (passthrough ? principal.userId() : cfg.username());
        String secret = useOidcToken
                ? principal.bearerToken().trim()
                : (passthrough ? principal.delegatedPassword() : cfg.password());
        String mode = useOidcToken ? "oidc" : (passthrough ? "basic" : "service");

        if (ttlMs <= 0) {
            Subject subject = buildSubject(connection, cfg, principal, useOidcToken, user, secret);
            return new ResolvedSubject(subject, null);
        }

        String cacheKey = buildSubjectCacheKey(targetUri, mode, cfg.stanza(), user, secret);
        long now = System.currentTimeMillis();
        CachedSubject cached = subjectCache.get(cacheKey);
        if (cached != null && cached.expiresAtMs() > now) {
            return new ResolvedSubject(cached.subject(), cacheKey);
        }

        Subject fresh = buildSubject(connection, cfg, principal, useOidcToken, user, secret);
        putCachedSubject(cacheKey, fresh, now + ttlMs, now);
        return new ResolvedSubject(fresh, cacheKey);
    }

    private Subject buildSubject(
            Connection connection,
            FileNetEnvironmentConfig cfg,
            GatewayPrincipal principal,
            boolean useOidcToken,
            String user,
            String secret
    ) {
        return useOidcToken
                ? createOidcTokenSubject(principal)
                : UserContext.createSubject(connection, user, secret, cfg.stanza());
    }

    private void putCachedSubject(String cacheKey, Subject subject, long expiresAtMs, long now) {
        if (subjectCache.size() >= MAX_SUBJECT_CACHE_ENTRIES) {
            for (Map.Entry<String, CachedSubject> entry : subjectCache.entrySet()) {
                if (entry.getValue().expiresAtMs() <= now) {
                    subjectCache.remove(entry.getKey(), entry.getValue());
                }
            }
            if (subjectCache.size() >= MAX_SUBJECT_CACHE_ENTRIES) {
                subjectCache.clear();
            }
        }
        subjectCache.put(cacheKey, new CachedSubject(subject, expiresAtMs));
    }

    private long subjectCacheTtlMs() {
        int seconds = (gatewayConfig != null && gatewayConfig.filenet() != null)
                ? gatewayConfig.filenet().subjectCacheTtlSeconds()
                : DEFAULT_SUBJECT_CACHE_TTL_SECONDS;
        return seconds <= 0 ? 0L : seconds * 1000L;
    }

    static String buildSubjectCacheKey(String uri, String mode, String stanza, String user, String secret) {
        String digest = sha256Hex(secret == null ? "" : secret);
        return uri + "|" + mode + "|" + (stanza == null ? "" : stanza) + "|" + (user == null ? "" : user) + "|" + digest;
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private void configureJaasAndSsl(FileNetEnvironmentConfig cfg) {
        String existingJaas = System.getProperty(JAAS_PROP);
        if ((existingJaas == null || existingJaas.isBlank()) && cfg.jaasConfigPath() != null) {
            System.setProperty(JAAS_PROP, cfg.jaasConfigPath());
        }
        if (cfg.disableSslVerification() && !sslInitialized) {
            if ("prod".equalsIgnoreCase(cfg.tier()) || RuntimeMode.current().isProduction()) {
                throw new IllegalStateException(
                        "Refusing to disable SSL verification for FileNet in production (tier=" + cfg.tier() + ")"
                );
            }
            synchronized (this) {
                if (!sslInitialized) {
                    disableSslVerification();
                    sslInitialized = true;
                }
            }
        }
    }

    private static void disableSslVerification() {
        try {
            TrustManager[] trustAll = {
                    new X509TrustManager() {
                        @Override
                        public X509Certificate[] getAcceptedIssuers() {
                            return new X509Certificate[0];
                        }

                        @Override
                        public void checkClientTrusted(X509Certificate[] certs, String authType) {
                        }

                        @Override
                        public void checkServerTrusted(X509Certificate[] certs, String authType) {
                        }
                    }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new SecureRandom());
            HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
            HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);
            LOG.warn("SSL certificate verification disabled for non-prod FileNet dev environment.");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to disable SSL verification", e);
        }
    }

    private record CachedSubject(Subject subject, long expiresAtMs) {
    }

    private record CachedValue<V>(V value, long expiresAtMs) {
    }

    private record ResolvedSubject(Subject subject, String cacheKey) {
    }

    public static final class AuthenticatedScope implements AutoCloseable {
        private final ObjectStore objectStore;
        private final String subjectCacheKey;
        private boolean closed;

        AuthenticatedScope(ObjectStore objectStore, String subjectCacheKey) {
            this.objectStore = objectStore;
            this.subjectCacheKey = subjectCacheKey;
        }

        public ObjectStore objectStore() {
            return objectStore;
        }

        String subjectCacheKey() {
            return subjectCacheKey;
        }

        @Override
        public void close() {
            if (!closed) {
                closed = true;
                UserContext.get().popSubject();
            }
        }
    }
}
