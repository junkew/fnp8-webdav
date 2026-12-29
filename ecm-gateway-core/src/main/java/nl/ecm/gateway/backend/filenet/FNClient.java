package nl.ecm.gateway.backend.filenet;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiConsumer;
import java.util.function.Function;
import java.util.stream.Stream;

import javax.security.auth.Subject;

import com.filenet.api.authentication.OpenTokenCredentials;
import com.filenet.api.collection.EngineCollection;
import com.filenet.api.collection.EngineSet;
import com.filenet.api.collection.IndependentObjectSet;
import com.filenet.api.collection.PageIterator;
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
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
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
    private static final int MAX_SUBJECT_CACHE_ENTRIES = 2048;
    private static final int MAX_METADATA_CACHE_ENTRIES = 8192;
    private static final int DEFAULT_SUBJECT_CACHE_TTL_SECONDS = 120;
    private static final int DEFAULT_FOLDER_CACHE_TTL_SECONDS = 30;
    private static final int DEFAULT_NODE_CACHE_TTL_SECONDS = 5;
    private static final int DEFAULT_PAGE_SIZE = 200;

    private static final PropertyFilter FOLDER_NAV_FILTER = buildIncludeFilter(
            0, "Id", "FolderName", "PathName"
    );
    private static final PropertyFilter DOCUMENT_DELETE_FILTER = buildIncludeFilter(
            1, "Id", "VersionSeries", "FoldersFiledIn"
    );
    private static final PropertyFilter DOCUMENT_TITLE_FILTER = buildIncludeFilter(
            0, "Id", "DocumentTitle"
    );
    private static final PropertyFilter RCR_LOOKUP_FILTER = buildIncludeFilter(
            1, "Id", "ContainmentName", "Head"
    );
    private static final PropertyFilter FOLDER_SEARCH_FILTER = buildIncludeFilter(
            0, "Id", "FolderName", "PathName", "DateCreated", "DateLastModified"
    );
    private static final PropertyFilter DOCUMENT_SEARCH_FILTER = buildIncludeFilter(
            1, "Id", "DocumentTitle", "Name", "MimeType", "ContentSize",
            "DateCreated", "DateLastModified", "MajorVersionNumber", "MinorVersionNumber",
            "IsReserved", "FoldersFiledIn", "PathName"
    );
    private static final PropertyFilter FOLDER_CONTAINEE_LINK_FILTER = buildIncludeFilter(
            1, "Id", "PathName", "Containees", "ContainmentName", "Head"
    );

    private final GatewayConfig gatewayConfig;

    @Inject
    public FNClient(GatewayConfig gatewayConfig) {
        this.gatewayConfig = gatewayConfig;
    }

    private final ReentrantLock initLock = new ReentrantLock();
    private final ReentrantLock sslLock = new ReentrantLock();
    private final ConcurrentHashMap<String, Connection> connectionCache = new ConcurrentHashMap<>();
    private final Cache<String, CachedSubject> subjectCache = Caffeine.newBuilder()
            .maximumSize(MAX_SUBJECT_CACHE_ENTRIES)
            .expireAfterWrite(Duration.ofMinutes(5))
            .build();
    private final Cache<String, CachedValue<Id>> folderIdCache = Caffeine.newBuilder()
            .maximumSize(MAX_METADATA_CACHE_ENTRIES)
            .expireAfterWrite(Duration.ofMinutes(2))
            .build();
    private final Cache<String, CachedValue<DavNode>> nodeCache = Caffeine.newBuilder()
            .maximumSize(MAX_METADATA_CACHE_ENTRIES)
            .expireAfterWrite(Duration.ofMinutes(1))
            .build();

    private volatile FileNetEnvironmentConfig envConfig;
    private volatile boolean sslInitialized;

    public FileNetEnvironmentConfig environmentConfig() {
        FileNetEnvironmentConfig cfg = envConfig;
        if (cfg == null) {
            initLock.lock();
            try {
                cfg = envConfig;
                if (cfg == null) {
                    cfg = FileNetEnvironmentConfig.load(
                            gatewayConfig.filenet().env(),
                            gatewayConfig.filenet().configFile().orElse(null)
                    );
                    envConfig = cfg;
                    LOG.info("Loaded FileNet environment profile: {}", cfg);
                }
            } finally {
                initLock.unlock();
            }
        }
        return cfg;
    }

    /**
     * Enforces the environment {@code readOnly} guardrail across ALL FileNet adapters
     * (WebDAV/WOPI repository, native ACL adapter, and CBR setup).
     */
    public void requireWritable() {
        FileNetEnvironmentConfig cfg = environmentConfig();
        if (cfg.readOnly()) {
            throw DavException.forbidden(
                    "FileNet environment '" + cfg.environment() + "' (" + cfg.tier() + ") is configured as read-only"
            );
        }
    }

    /**
     * Maps a gateway {@link DavPath} into the configured {@code gateway.filenet.root-folder} scope.
     */
    public String toFileNetPath(DavPath davPath) {
        String root = configuredRootFolder();
        if (davPath == null || davPath.isRoot()) {
            return root;
        }
        return "/".equals(root) ? davPath.value() : root + davPath.value();
    }

    /**
     * Maps an absolute FileNet ObjectStore path back into a gateway {@link DavPath} relative to
     * {@code gateway.filenet.root-folder}. Returns {@link Optional#empty()} if outside the configured scope.
     */
    public Optional<DavPath> fromFileNetPath(String fileNetPath) {
        if (fileNetPath == null || fileNetPath.isBlank()) {
            return Optional.empty();
        }
        String normalized = DavPath.of(fileNetPath).value();
        String root = configuredRootFolder();
        if ("/".equals(root)) {
            return Optional.of(DavPath.of(normalized));
        }
        if (normalized.equals(root)) {
            return Optional.of(DavPath.ROOT);
        }
        String prefix = root + "/";
        if (normalized.startsWith(prefix)) {
            return Optional.of(DavPath.of(normalized.substring(root.length())));
        }
        return Optional.empty();
    }

    public String configuredRootFolder() {
        String raw = (gatewayConfig != null && gatewayConfig.filenet() != null)
                ? gatewayConfig.filenet().rootFolder()
                : "/";
        return DavPath.of(raw).value();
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
                subjectCache.invalidate(scope.subjectCacheKey());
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
        final Runnable popAction;
        final String cacheKey;
        if (useOidcToken) {
            ScopedOpenTokenCredentials oidcCreds = createScopedOidcCredentials(principal);
            oidcCreds.pushCredential();
            popAction = oidcCreds::popCredential;
            cacheKey = null;
        } else {
            ResolvedSubject resolved = resolveSubject(connection, cfg, targetUri, principal, passthrough);
            UserContext uc = UserContext.get();
            uc.pushSubject(resolved.subject());
            popAction = uc::popSubject;
            cacheKey = resolved.cacheKey();
        }

        try {
            boolean eager = gatewayConfig != null && gatewayConfig.filenet().eagerFetchObjectStore();
            Domain domain = eager
                    ? Factory.Domain.fetchInstance(connection, null, null)
                    : Factory.Domain.getInstance(connection, null);
            ObjectStore os = eager
                    ? Factory.ObjectStore.fetchInstance(domain, cfg.objectStoreName(), null)
                    : Factory.ObjectStore.getInstance(domain, cfg.objectStoreName());
            return new AuthenticatedScope(os, cacheKey, Thread.currentThread(), popAction);
        } catch (Throwable t) {
            popAction.run();
            if (t instanceof RuntimeException e) {
                if (isNotAuthenticated(e) && cacheKey != null) {
                    subjectCache.invalidate(cacheKey);
                }
                throw mapFileNetException(e);
            }
            throw t;
        }
    }

    /**
     * Lightweight readiness check for Kubernetes/OpenShift {@code /q/health/ready} when the
     * {@code filenet} backend is active. Uses {@code fetchInstance} when service credentials exist,
     * or verifies TCP connectivity to the CPE WSI endpoint in passwordless OIDC mode.
     */
    public boolean probeReadiness() {
        try {
            FileNetEnvironmentConfig cfg = environmentConfig();
            if (cfg.uri() == null || cfg.uri().isBlank() || cfg.objectStoreName() == null || cfg.objectStoreName().isBlank()) {
                return false;
            }
            if (cfg.username() == null || cfg.username().isBlank() || cfg.password() == null || cfg.password().isBlank()) {
                return probeEndpointTcpReachable(cfg.uri());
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

    private static boolean probeEndpointTcpReachable(String rawUri) {
        try {
            URI uri = URI.create(rawUri);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return false;
            }
            int port = uri.getPort() > 0 ? uri.getPort() : ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80);
            try (Socket sock = new Socket()) {
                sock.connect(new InetSocketAddress(host, port), 3000);
                return true;
            }
        } catch (Exception e) {
            LOG.warn("FileNet CPE TCP readiness probe failed ({}): {}", rawUri, e.getMessage());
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

    /**
     * Builds JACE {@link OpenTokenCredentials} for passwordless OIDC Bearer token propagation.
     * Note: JACE WSI ({@code ClientOperation.getCredential()}) requires {@link OpenTokenCredentials}
     * to be pushed directly onto the JACE credentials stack ({@code Credentials.push()}/{@code doAs()}),
     * NOT wrapped inside a JAAS {@link Subject}.
     */
    public OpenTokenCredentials createOidcTokenCredentials(GatewayPrincipal principal) {
        return createScopedOidcCredentials(principal);
    }

    private ScopedOpenTokenCredentials createScopedOidcCredentials(GatewayPrincipal principal) {
        String customHeader = (gatewayConfig != null && gatewayConfig.filenet().oidcTokenHeader().isPresent())
                ? gatewayConfig.filenet().oidcTokenHeader().get().trim()
                : null;
        String token = principal.bearerToken().trim();
        String effectiveHeader = (customHeader != null && !customHeader.isEmpty()) ? customHeader : null;
        String effectiveToken = (effectiveHeader != null
                && "Authorization".equalsIgnoreCase(effectiveHeader)
                && !token.regionMatches(true, 0, "Bearer ", 0, 7))
                ? "Bearer " + token
                : token;
        LOG.debug("Created passwordless FileNet CPE OpenTokenCredentials for user='{}' (customHeader={})",
                principal.userId(), effectiveHeader == null ? "default" : effectiveHeader);
        return new ScopedOpenTokenCredentials(principal.userId(), effectiveToken, null, effectiveHeader);
    }

    public Subject createOidcTokenSubject(GatewayPrincipal principal) {
        OpenTokenCredentials creds = createOidcTokenCredentials(principal);
        Subject subject = new Subject();
        subject.getPrivateCredentials().add(creds);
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
        subjectCache.invalidateAll();
        connectionCache.clear();
        folderIdCache.invalidateAll();
        nodeCache.invalidateAll();
    }

    /**
     * Evicts all cached {@link Subject} entries.
     */
    public void invalidateSubjectCache() {
        subjectCache.invalidateAll();
    }

    // --- Per-principal short-TTL read-only metadata caches (credential-scoped, multi-pod & ACL safe) ---

    public Optional<Id> getCachedFolderId(GatewayPrincipal principal, String fileNetFolderPath) {
        long ttlMs = folderCacheTtlMs();
        if (ttlMs <= 0 || fileNetFolderPath == null) {
            return Optional.empty();
        }
        String key = metadataCacheKey(principal, fileNetFolderPath);
        CachedValue<Id> entry = folderIdCache.getIfPresent(key);
        if (entry != null && entry.expiresAtMs() > System.currentTimeMillis()) {
            return Optional.of(entry.value());
        }
        if (entry != null) {
            folderIdCache.invalidate(key);
        }
        return Optional.empty();
    }

    public void putCachedFolderId(GatewayPrincipal principal, String fileNetFolderPath, Id folderId) {
        long ttlMs = folderCacheTtlMs();
        if (ttlMs <= 0 || fileNetFolderPath == null || folderId == null) {
            return;
        }
        long now = System.currentTimeMillis();
        folderIdCache.put(metadataCacheKey(principal, fileNetFolderPath), new CachedValue<>(folderId, now + ttlMs));
    }

    public Optional<DavNode> getCachedNode(GatewayPrincipal principal, DavPath path) {
        long ttlMs = nodeCacheTtlMs();
        if (ttlMs <= 0 || path == null) {
            return Optional.empty();
        }
        String key = metadataCacheKey(principal, path.value());
        CachedValue<DavNode> entry = nodeCache.getIfPresent(key);
        if (entry != null && entry.expiresAtMs() > System.currentTimeMillis()) {
            return Optional.of(entry.value());
        }
        if (entry != null) {
            nodeCache.invalidate(key);
        }
        return Optional.empty();
    }

    public void putCachedNode(GatewayPrincipal principal, DavPath path, DavNode node) {
        long ttlMs = nodeCacheTtlMs();
        if (ttlMs <= 0 || path == null || node == null) {
            return;
        }
        long now = System.currentTimeMillis();
        nodeCache.put(metadataCacheKey(principal, path.value()), new CachedValue<>(node, now + ttlMs));
    }

    /**
     * Invalidates cached folder-ID and node entries for {@code path} (and any descendants when a
     * folder is deleted or moved) across all principals on this pod.
     */
    public void invalidatePath(DavPath davPath, String fileNetPath) {
        if (davPath != null) {
            if (davPath.isRoot()) {
                nodeCache.invalidateAll();
            } else {
                String suffix = "|" + davPath.value();
                String prefix = suffix + "/";
                nodeCache.asMap().keySet().removeIf(k -> k.endsWith(suffix) || k.contains(prefix));
            }
        }
        if (fileNetPath != null) {
            if ("/".equals(fileNetPath)) {
                folderIdCache.invalidateAll();
            } else {
                String fnSuffix = "|" + fileNetPath;
                String fnPrefix = fnSuffix + "/";
                folderIdCache.asMap().keySet().removeIf(k -> k.endsWith(fnSuffix) || k.contains(fnPrefix));
            }
        }
    }

    int connectionCacheSize() {
        return connectionCache.size();
    }

    int subjectCacheSize() {
        return subjectCache.asMap().size();
    }

    int folderIdCacheSize() {
        return folderIdCache.asMap().size();
    }

    int nodeCacheSize() {
        return nodeCache.asMap().size();
    }

    /**
     * Scopes metadata cache entries by userId, authType, AND credential SHA-256 digest so an
     * attacker supplying wrong Basic credentials can NEVER hit another caller's cached node.
     */
    static String metadataCacheKey(GatewayPrincipal principal, String path) {
        if (principal == null) {
            return "service|||" + path;
        }
        String credentialMaterial = principal.isBasicPassthrough()
                ? (principal.delegatedPassword() == null ? "" : principal.delegatedPassword())
                : (principal.isKeycloakOidc()
                        ? (principal.bearerToken() == null ? "" : principal.bearerToken())
                        : "");
        String credDigest = credentialMaterial.isEmpty() ? "" : sha256Hex(credentialMaterial);
        return principal.userId() + "|" + principal.authType().name() + "|" + credDigest + "|" + path;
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

    public static PropertyFilter folderSearchFilter() {
        return FOLDER_SEARCH_FILTER;
    }

    public static PropertyFilter documentSearchFilter() {
        return DOCUMENT_SEARCH_FILTER;
    }

    public static PropertyFilter folderContaineeLinkFilter() {
        return FOLDER_CONTAINEE_LINK_FILTER;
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

    /**
     * Iterates a FileNet {@link EngineSet} using {@link PageIterator} with an explicit page size
     * and hard safety cap to avoid unbounded SOAP fetches on huge folders.
     */
    public static <T> List<T> toListBounded(
            EngineSet set,
            Class<T> elementType,
            int pageSize,
            int maxItems
    ) {
        if (set == null || maxItems <= 0) {
            return List.of();
        }
        List<T> items = new ArrayList<>();
        PageIterator pageIt = set.pageIterator();
        if (pageIt == null) {
            return toList(set, elementType);
        }
        pageIt.setPageSize(Math.max(10, Math.min(pageSize, maxItems)));
        while (items.size() < maxItems && pageIt.nextPage()) {
            Object[] page = pageIt.getCurrentPage();
            if (page == null) {
                continue;
            }
            for (Object obj : page) {
                if (elementType.isInstance(obj)) {
                    items.add(elementType.cast(obj));
                    if (items.size() >= maxItems) {
                        break;
                    }
                }
            }
        }
        return items;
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
            boolean passthrough
    ) {
        long ttlMs = subjectCacheTtlMs();
        String user = passthrough ? principal.userId() : cfg.username();
        String secret = passthrough ? principal.delegatedPassword() : cfg.password();
        String mode = passthrough ? "basic" : "service";

        if (ttlMs <= 0) {
            Subject subject = UserContext.createSubject(connection, user, secret, cfg.stanza());
            return new ResolvedSubject(subject, null);
        }

        String cacheKey = buildSubjectCacheKey(targetUri, mode, cfg.stanza(), user, secret);
        long now = System.currentTimeMillis();
        CachedSubject cached = subjectCache.getIfPresent(cacheKey);
        if (cached != null && cached.expiresAtMs() > now) {
            return new ResolvedSubject(cached.subject(), cacheKey);
        }

        Subject fresh = UserContext.createSubject(connection, user, secret, cfg.stanza());
        subjectCache.put(cacheKey, new CachedSubject(fresh, now + ttlMs));
        return new ResolvedSubject(fresh, cacheKey);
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
            String tier = cfg.tier() == null ? "" : cfg.tier().trim().toLowerCase(Locale.ROOT);
            if ("prod".equals(tier) || "production".equals(tier) || RuntimeMode.current().isProduction()) {
                throw new IllegalStateException(
                        "Refusing to disable SSL verification for FileNet in production (tier=" + cfg.tier() + ")"
                );
            }
            sslLock.lock();
            try {
                if (!sslInitialized) {
                    LOG.warn("disableSslVerification is ignored for security compliance; "
                            + "import the FileNet CPE CA certificate into the JVM truststore "
                            + "(-Djavax.net.ssl.trustStore) for verified TLS.");
                    sslInitialized = true;
                }
            } finally {
                sslLock.unlock();
            }
        }
    }

    private record CachedSubject(Subject subject, long expiresAtMs) {
    }

    private record CachedValue<V>(V value, long expiresAtMs) {
    }

    private record ResolvedSubject(Subject subject, String cacheKey) {
    }

    private static final class ScopedOpenTokenCredentials extends OpenTokenCredentials {
        ScopedOpenTokenCredentials(String userName, String token, String realm, String httpCustomHeader) {
            super(userName, token, realm, httpCustomHeader);
        }

        void pushCredential() {
            super.push();
        }

        void popCredential() {
            super.pop();
        }
    }

    public static final class AuthenticatedScope implements AutoCloseable {
        private final ObjectStore objectStore;
        private final String subjectCacheKey;
        private final Thread ownerThread;
        private final Runnable popAction;
        private boolean closed;

        AuthenticatedScope(ObjectStore objectStore, String subjectCacheKey, Thread ownerThread, Runnable popAction) {
            this.objectStore = objectStore;
            this.subjectCacheKey = subjectCacheKey;
            this.ownerThread = ownerThread;
            this.popAction = popAction;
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
                if (Thread.currentThread() != ownerThread) {
                    LOG.warn("AuthenticatedScope closed on thread '{}' instead of owner thread '{}' — skipping cross-thread credential pop",
                            Thread.currentThread().getName(), ownerThread.getName());
                    return;
                }
                popAction.run();
            }
        }
    }
}
