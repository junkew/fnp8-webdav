package nl.ecm.gateway.core.search;

import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchHit;
import nl.ecm.gateway.core.domain.SearchResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Pure JDK 21 HTTPS client for OpenSearch 2.x supporting verified PEM Root CA trust, Keycloak
 * OIDC Bearer JWT passthrough (activating OpenSearch Document-Level Security &amp; Field-Level
 * Security), and fallback query-level DLS trimming for non-OIDC callers.
 */
@ApplicationScoped
public class OpenSearchClient {

    private static final Logger LOG = LoggerFactory.getLogger(OpenSearchClient.class);
    private static final int MAX_QUERY_LENGTH = 256;
    private static final int MAX_QUERY_TOKENS = 10;
    // Zero-Trust Separation of Duties: only explicit compliance/audit group may bypass DLS,
    // never GRP_PlatformAdmins, GRP_TechBeheer, DEV_PERSONA, or arbitrary "admin" usernames.
    private static final Set<String> COMPLIANCE_BYPASS_GROUPS = Set.of("grp_compliance");
    private static final Set<String> META_ONLY_GROUPS = Set.of("grp_kcc_frontoffice", "fnp8-meta-viewer");

    @Inject
    GatewayConfig config;

    private final ReentrantLock indexLock = new ReentrantLock();
    private final ReentrantLock clientLock = new ReentrantLock();
    private volatile HttpClient httpClient;
    private volatile boolean indexEnsured;
    private volatile String cachedDevPassword;

    public boolean isEnabled() {
        return config != null && config.opensearch() != null && config.opensearch().enabled();
    }

    public String indexName() {
        return config != null && config.opensearch() != null ? config.opensearch().indexName() : "ecm-documents";
    }

    public String baseUrl() {
        String raw = config != null && config.opensearch() != null ? config.opensearch().url() : "https://localhost:9200";
        return raw.endsWith("/") ? raw.substring(0, raw.length() - 1) : raw;
    }

    public boolean ping() {
        if (!isEnabled()) {
            return false;
        }
        try {
            HttpResponse<String> res = sendServiceRequest("GET", "/_cluster/health", null);
            return res.statusCode() == 200;
        } catch (Exception e) {
            LOG.warn("OpenSearch ping failed ({}): {}", baseUrl(), e.getMessage());
            return false;
        }
    }

    public void ensureIndex() {
        if (indexEnsured) {
            return;
        }
        indexLock.lock();
        try {
            if (indexEnsured) {
                return;
            }
            try {
                HttpResponse<String> head = sendServiceRequest("HEAD", "/" + urlEncode(indexName()), null);
                if (head.statusCode() == 200) {
                    indexEnsured = true;
                    return;
                }
                int configuredReplicas = (config != null && config.opensearch() != null)
                        ? config.opensearch().replicas()
                        : -1;
                int replicas = configuredReplicas >= 0
                        ? configuredReplicas
                        : (RuntimeMode.current().isProduction() ? 1 : 0);
                JsonObject mapping = new JsonObject()
                        .put("settings", new JsonObject()
                                .put("number_of_shards", 1)
                                .put("number_of_replicas", replicas))
                        .put("mappings", new JsonObject()
                                .put("properties", new JsonObject()
                                        .put("id", new JsonObject().put("type", "keyword"))
                                        .put("path", new JsonObject()
                                                .put("type", "text")
                                                .put("fields", new JsonObject().put("keyword", new JsonObject().put("type", "keyword"))))
                                        .put("parentPath", new JsonObject().put("type", "keyword"))
                                        .put("name", new JsonObject()
                                                .put("type", "text")
                                                .put("fields", new JsonObject().put("keyword", new JsonObject().put("type", "keyword"))))
                                        .put("nodeType", new JsonObject().put("type", "keyword"))
                                        .put("backend", new JsonObject().put("type", "keyword"))
                                        .put("documentClass", new JsonObject().put("type", "keyword"))
                                        .put("contentType", new JsonObject().put("type", "keyword"))
                                        .put("sizeBytes", new JsonObject().put("type", "long"))
                                        .put("versionLabel", new JsonObject().put("type", "keyword"))
                                        .put("lastModifiedAt", new JsonObject().put("type", "date"))
                                        .put("owner", new JsonObject().put("type", "keyword"))
                                        .put("creator", new JsonObject().put("type", "keyword"))
                                        .put("zaakNummer", new JsonObject()
                                                .put("type", "text")
                                                .put("fields", new JsonObject().put("keyword", new JsonObject().put("type", "keyword"))))
                                        .put("documentType", new JsonObject().put("type", "keyword"))
                                        .put("vertrouwelijkheid", new JsonObject().put("type", "keyword"))
                                        .put("documentStatus", new JsonObject().put("type", "keyword"))
                                        .put("folderType", new JsonObject().put("type", "keyword"))
                                        .put("content_text", new JsonObject().put("type", "text"))
                                        .put("allowed_principals", new JsonObject().put("type", "keyword"))
                                        .put("allowed_groups", new JsonObject().put("type", "keyword"))
                                        .put("denied_principals", new JsonObject().put("type", "keyword"))
                                        .put("denied_groups", new JsonObject().put("type", "keyword"))
                                ));
                HttpResponse<String> created = sendServiceRequest("PUT", "/" + urlEncode(indexName()), mapping.encode());
                if (created.statusCode() >= 200 && created.statusCode() < 300) {
                    LOG.info("Created OpenSearch index '{}' with ECM DLS/FLS mappings (replicas={})", indexName(), replicas);
                    indexEnsured = true;
                } else {
                    LOG.warn("Failed creating OpenSearch index '{}': HTTP {} {}",
                            indexName(), created.statusCode(), created.body());
                }
            } catch (Exception e) {
                LOG.warn("OpenSearch ensureIndex failed: {}", e.getMessage());
            }
        } finally {
            indexLock.unlock();
        }
    }

    public boolean indexDocument(String docId, JsonObject doc) {
        ensureIndex();
        try {
            String safeId = urlEncode(docId);
            HttpResponse<String> res = sendServiceRequest(
                    "PUT",
                    "/" + urlEncode(indexName()) + "/_doc/" + safeId,
                    doc.encode()
            );
            if (res.statusCode() >= 200 && res.statusCode() < 300) {
                return true;
            }
            LOG.warn("OpenSearch index failed for {}: HTTP {} {}", docId, res.statusCode(), res.body());
            return false;
        } catch (Exception e) {
            LOG.warn("OpenSearch index error for {}: {}", docId, e.getMessage());
            return false;
        }
    }

    /**
     * Bulk-indexes up to hundreds of documents in a single OpenSearch {@code _bulk} NDJSON HTTP
     * round-trip, returning the number of successfully indexed documents.
     */
    public int bulkIndexDocuments(Map<String, JsonObject> documentsById) {
        if (!isEnabled() || documentsById == null || documentsById.isEmpty()) {
            return 0;
        }
        ensureIndex();
        StringBuilder ndjson = new StringBuilder(documentsById.size() * 512);
        String targetIndex = indexName();
        for (Map.Entry<String, JsonObject> entry : documentsById.entrySet()) {
            JsonObject meta = new JsonObject().put("index", new JsonObject()
                    .put("_index", targetIndex)
                    .put("_id", entry.getKey()));
            ndjson.append(meta.encode()).append('\n')
                    .append(entry.getValue().encode()).append('\n');
        }
        try {
            HttpResponse<String> res = sendServiceRequestNdjson("POST", "/_bulk", ndjson.toString());
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                LOG.warn("OpenSearch _bulk returned HTTP {} ({} docs)", res.statusCode(), documentsById.size());
                return 0;
            }
            JsonObject parsed = new JsonObject(res.body());
            if (!Boolean.TRUE.equals(parsed.getBoolean("errors"))) {
                return documentsById.size();
            }
            int succeeded = 0;
            JsonArray items = parsed.getJsonArray("items", new JsonArray());
            for (int i = 0; i < items.size(); i++) {
                JsonObject item = items.getJsonObject(i);
                JsonObject idx = item != null ? item.getJsonObject("index") : null;
                int status = idx != null ? idx.getInteger("status", 500) : 500;
                if (status >= 200 && status < 300) {
                    succeeded++;
                }
            }
            return succeeded;
        } catch (Exception e) {
            LOG.warn("OpenSearch _bulk error ({} docs): {}", documentsById.size(), e.getMessage());
            return 0;
        }
    }

    public boolean deleteByPath(DavPath path) {
        if (!isEnabled() || path == null) {
            return true;
        }
        try {
            JsonObject body = new JsonObject().put("query", new JsonObject()
                    .put("bool", new JsonObject().put("should", new JsonArray()
                            .add(new JsonObject().put("term", new JsonObject().put("path.keyword", path.value())))
                            .add(new JsonObject().put("prefix", new JsonObject().put("path.keyword",
                                    path.isRoot() ? "/" : path.value() + "/"))))));
            HttpResponse<String> res = sendServiceRequest(
                    "POST", "/" + urlEncode(indexName()) + "/_delete_by_query?conflicts=proceed", body.encode()
            );
            if (res.statusCode() >= 200 && res.statusCode() < 300) {
                return true;
            }
            LOG.warn("OpenSearch deleteByPath({}) returned HTTP {}", path, res.statusCode());
            return false;
        } catch (Exception e) {
            LOG.warn("OpenSearch deleteByPath({}) failed: {}", path, e.getMessage());
            return false;
        }
    }

    public void refreshIndex() {
        if (!isEnabled()) {
            return;
        }
        try {
            sendServiceRequest("POST", "/" + urlEncode(indexName()) + "/_refresh", null);
        } catch (Exception ignored) {
        }
    }

    public SearchResult search(
            GatewayPrincipal principal,
            DavPath root,
            String rawQuery,
            String typeFilter,
            int limit
    ) {
        if (principal == null) {
            throw DavException.unauthorized("Authentication required for OpenSearch queries");
        }
        ensureIndex();
        long startNs = System.nanoTime();
        String query = rawQuery == null ? "" : rawQuery.trim();
        if (query.length() > MAX_QUERY_LENGTH) {
            query = query.substring(0, MAX_QUERY_LENGTH).trim();
        }
        int capped = Math.max(1, Math.min(limit, 200));

        boolean forwardOidcJwt = principal.isKeycloakOidc()
                && principal.bearerToken() != null
                && !principal.bearerToken().isBlank();
        boolean restrictToMetadataOnly = !forwardOidcJwt && isMetadataOnlyPrincipal(principal);

        JsonArray searchFields = new JsonArray()
                .add("name^5")
                .add("zaakNummer^4")
                .add("documentType^3")
                .add("path^2")
                .add("owner")
                .add("creator")
                .add("vertrouwelijkheid")
                .add("documentStatus");
        if (!restrictToMetadataOnly) {
            searchFields.add("content_text^2");
        }

        JsonArray must = new JsonArray().add(new JsonObject()
                .put("query_string", new JsonObject()
                        .put("query", buildLuceneWildcardQuery(query))
                        .put("fields", searchFields)
                        .put("default_operator", "AND")
                        .put("lenient", true)));

        JsonArray filters = new JsonArray();
        JsonArray mustNot = new JsonArray();
        if (root != null && !root.isRoot()) {
            String prefix = root.value();
            filters.add(new JsonObject().put("bool", new JsonObject()
                    .put("should", new JsonArray()
                            .add(new JsonObject().put("term", new JsonObject().put("path.keyword", prefix)))
                            .add(new JsonObject().put("prefix", new JsonObject().put("path.keyword", prefix + "/"))))
                    .put("minimum_should_match", 1)));
        }
        if ("folder".equalsIgnoreCase(typeFilter)) {
            filters.add(new JsonObject().put("term", new JsonObject().put("nodeType", "folder")));
        } else if ("document".equalsIgnoreCase(typeFilter)) {
            filters.add(new JsonObject().put("term", new JsonObject().put("nodeType", "document")));
        }

        // When no Keycloak JWT is forwarded (Basic/dev mode), enforce equivalent DLS + strict DENY-wins
        if (!forwardOidcJwt && !hasComplianceBypass(principal)) {
            String lowerUser = principal.userId().toLowerCase(Locale.ROOT);
            JsonArray userPrincipals = new JsonArray()
                    .add("#AUTHENTICATED-USERS")
                    .add("user:" + lowerUser)
                    .add("user:" + principal.userId());
            JsonArray groupTokens = collectPrincipalGroupTokens(principal);
            JsonArray deniedPrincipalTokens = new JsonArray()
                    .add("#AUTHENTICATED-USERS")
                    .add("user:" + lowerUser)
                    .add("user:" + principal.userId());
            for (int i = 0; i < groupTokens.size(); i++) {
                String g = groupTokens.getString(i);
                deniedPrincipalTokens.add("group:" + g);
                deniedPrincipalTokens.add("group:" + g.toLowerCase(Locale.ROOT));
            }

            JsonArray aclShould = new JsonArray()
                    .add(new JsonObject().put("terms", new JsonObject().put("allowed_principals", userPrincipals)));
            if (!groupTokens.isEmpty()) {
                aclShould.add(new JsonObject().put("terms", new JsonObject().put("allowed_groups", groupTokens)));
            }
            filters.add(new JsonObject().put("bool", new JsonObject()
                    .put("should", aclShould)
                    .put("minimum_should_match", 1)));

            // Strict DENY-wins precedence matching IBM FileNet P8 & roles.yml
            mustNot.add(new JsonObject().put("terms", new JsonObject().put("denied_principals", deniedPrincipalTokens)));
            if (!groupTokens.isEmpty()) {
                mustNot.add(new JsonObject().put("terms", new JsonObject().put("denied_groups", groupTokens)));
            }
        }

        JsonObject highlightFields = new JsonObject().put("name", new JsonObject());
        if (!restrictToMetadataOnly) {
            highlightFields.put("content_text", new JsonObject().put("fragment_size", 140).put("number_of_fragments", 1));
        }

        JsonObject boolQuery = new JsonObject()
                .put("must", must)
                .put("filter", filters);
        if (!mustNot.isEmpty()) {
            boolQuery.put("must_not", mustNot);
        }

        JsonObject searchBody = new JsonObject()
                .put("size", capped)
                .put("_source", new JsonObject().put("excludes", new JsonArray().add("content_text")))
                .put("highlight", new JsonObject().put("fields", highlightFields))
                .put("query", new JsonObject().put("bool", boolQuery));

        try {
            HttpResponse<String> res = forwardOidcJwt
                    ? sendBearerRequest("POST", "/" + urlEncode(indexName()) + "/_search", searchBody.encode(), principal.bearerToken())
                    : sendServiceRequest("POST", "/" + urlEncode(indexName()) + "/_search", searchBody.encode());

            if (res.statusCode() != 200) {
                throw new IllegalStateException("OpenSearch search returned HTTP " + res.statusCode() + ": " + res.body());
            }

            JsonObject parsed = new JsonObject(res.body());
            JsonObject hitsObj = parsed.getJsonObject("hits", new JsonObject());
            int total = hitsObj.getJsonObject("total", new JsonObject()).getInteger("value", 0);
            JsonArray hitsArr = hitsObj.getJsonArray("hits", new JsonArray());

            List<SearchHit> out = new ArrayList<>(hitsArr.size());
            for (int i = 0; i < hitsArr.size(); i++) {
                JsonObject hit = hitsArr.getJsonObject(i);
                JsonObject src = hit.getJsonObject("_source", new JsonObject());
                JsonObject hl = hit.getJsonObject("highlight");

                String matchedIn = "opensearch";
                if (hl != null && hl.containsKey("content_text")) {
                    matchedIn = "fulltext";
                } else if (hl != null && hl.containsKey("name")) {
                    matchedIn = "name";
                }

                Map<String, String> meta = new LinkedHashMap<>();
                putIfPresent(meta, "ZaakNummer", src.getString("zaakNummer"));
                putIfPresent(meta, "DocumentType", src.getString("documentType"));
                putIfPresent(meta, "Vertrouwelijkheid", src.getString("vertrouwelijkheid"));
                putIfPresent(meta, "DocumentStatus", src.getString("documentStatus"));
                putIfPresent(meta, "Owner", src.getString("owner"));
                if (hl != null && hl.getJsonArray("content_text") != null && !hl.getJsonArray("content_text").isEmpty()) {
                    meta.put("snippet", hl.getJsonArray("content_text").getString(0));
                }

                Instant modified = parseInstant(src.getString("lastModifiedAt"));
                out.add(new SearchHit(
                        src.getString("id", hit.getString("_id", "")),
                        src.getString("path", "/"),
                        src.getString("parentPath", "/"),
                        src.getString("name", ""),
                        "folder".equalsIgnoreCase(src.getString("nodeType")),
                        src.getString("contentType", ""),
                        src.getLong("sizeBytes", 0L),
                        src.getString("versionLabel", ""),
                        modified,
                        matchedIn,
                        meta
                ));
            }
            long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
            return new SearchResult(
                    query,
                    root == null ? "/" : root.value(),
                    forwardOidcJwt ? "opensearch-oidc-dls" : "opensearch-dls",
                    elapsedMs,
                    total,
                    total > out.size(),
                    List.copyOf(out)
            );
        } catch (Exception e) {
            throw new IllegalStateException("OpenSearch query failed: " + e.getMessage(), e);
        }
    }

    private HttpResponse<String> sendServiceRequest(String method, String path, String jsonBody) throws Exception {
        String user = config.opensearch().username();
        String pass = resolveServicePassword();
        String auth = "Basic " + Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.UTF_8));
        return sendRaw(method, path, jsonBody, auth, "application/json; charset=utf-8");
    }

    private HttpResponse<String> sendServiceRequestNdjson(String method, String path, String ndjsonBody) throws Exception {
        String user = config.opensearch().username();
        String pass = resolveServicePassword();
        String auth = "Basic " + Base64.getEncoder().encodeToString((user + ":" + pass).getBytes(StandardCharsets.UTF_8));
        return sendRaw(method, path, ndjsonBody, auth, "application/x-ndjson; charset=utf-8");
    }

    private HttpResponse<String> sendBearerRequest(String method, String path, String jsonBody, String jwt) throws Exception {
        String token = jwt.trim();
        String auth = token.regionMatches(true, 0, "Bearer ", 0, 7) ? token : "Bearer " + token;
        return sendRaw(method, path, jsonBody, auth, "application/json; charset=utf-8");
    }

    private HttpResponse<String> sendRaw(
            String method,
            String path,
            String body,
            String authHeader,
            String contentType
    ) throws Exception {
        HttpRequest.BodyPublisher pub = body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8);
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(baseUrl() + path))
                .timeout(Duration.ofSeconds(20))
                .header("Authorization", authHeader)
                .method(method, pub);
        if (body != null) {
            req.header("Content-Type", contentType);
        }
        return client().send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private String resolveServicePassword() {
        if (config != null && config.opensearch() != null && config.opensearch().password().isPresent()) {
            String configured = config.opensearch().password().get().trim();
            if (!configured.isEmpty()) {
                return configured;
            }
        }
        String fromEnv = System.getenv("OPENSEARCH_ADMIN_PASSWORD");
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv.trim();
        }
        if (RuntimeMode.current().isProduction()) {
            throw new IllegalStateException(
                    "gateway.opensearch.password (or OPENSEARCH_ADMIN_PASSWORD) must be explicitly configured in production"
            );
        }
        String cached = cachedDevPassword;
        if (cached != null) {
            return cached;
        }
        // Local dev fallback only: read OPENSEARCH_ADMIN_PASSWORD once from gitignored .env.opensearch
        for (Path candidate : List.of(Path.of(".env.opensearch"), Path.of("..", ".env.opensearch"))) {
            if (Files.isRegularFile(candidate)) {
                try {
                    for (String line : Files.readAllLines(candidate, StandardCharsets.UTF_8)) {
                        if (line.startsWith("OPENSEARCH_ADMIN_PASSWORD=")) {
                            cachedDevPassword = line.substring("OPENSEARCH_ADMIN_PASSWORD=".length()).trim();
                            return cachedDevPassword;
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        throw new IllegalStateException("OpenSearch password not configured (set gateway.opensearch.password or .env.opensearch)");
    }

    private HttpClient client() {
        HttpClient existing = httpClient;
        if (existing != null) {
            return existing;
        }
        clientLock.lock();
        try {
            if (httpClient == null) {
                HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
                SSLContext ssl = buildPemTrustSslContext();
                if (ssl != null) {
                    builder.sslContext(ssl);
                }
                httpClient = builder.build();
            }
            return httpClient;
        } finally {
            clientLock.unlock();
        }
    }

    @PreDestroy
    void closeClient() {
        HttpClient existing = httpClient;
        httpClient = null;
        if (existing != null) {
            existing.close();
        }
    }

    private SSLContext buildPemTrustSslContext() {
        boolean explicitCa = config != null && config.opensearch() != null
                && config.opensearch().caCertFile().isPresent()
                && !config.opensearch().caCertFile().get().isBlank();
        Path caPath = resolveCaCertPath();
        if (caPath == null || !Files.isRegularFile(caPath)) {
            if (explicitCa && RuntimeMode.current().isProduction()) {
                throw new IllegalStateException("Configured OpenSearch CA cert file does not exist: " + caPath);
            }
            return null;
        }
        try (InputStream in = Files.newInputStream(caPath)) {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> certs = cf.generateCertificates(in);
            KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
            ks.load(null, null);
            int idx = 0;
            for (Certificate cert : certs) {
                ks.setCertificateEntry("opensearch-ca-" + (idx++), cert);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, tmf.getTrustManagers(), null);
            LOG.info("Loaded verified OpenSearch Root CA from {} ({} cert(s))", caPath, idx);
            return sc;
        } catch (Exception e) {
            if (explicitCa) {
                throw new IllegalStateException("Failed loading configured OpenSearch CA cert " + caPath + ": " + e.getMessage(), e);
            }
            LOG.warn("Failed loading OpenSearch CA cert {}: {}", caPath, e.getMessage());
            return null;
        }
    }

    private Path resolveCaCertPath() {
        if (config != null && config.opensearch() != null && config.opensearch().caCertFile().isPresent()) {
            String raw = config.opensearch().caCertFile().get().trim();
            if (!raw.isEmpty()) {
                return Path.of(raw);
            }
        }
        String home = System.getProperty("user.home");
        if (home != null && !home.isBlank()) {
            Path defaultCa = Path.of(home, ".ecm-gateway-certs", "opensearch", "root-ca.pem");
            if (Files.isRegularFile(defaultCa)) {
                return defaultCa;
            }
        }
        return null;
    }

    private static boolean hasComplianceBypass(GatewayPrincipal principal) {
        if (principal == null) {
            return false;
        }
        return principal.hasAnyRoleOrGroup(List.copyOf(COMPLIANCE_BYPASS_GROUPS));
    }

    private static boolean isMetadataOnlyPrincipal(GatewayPrincipal principal) {
        if (principal == null) {
            return true;
        }
        return principal.hasAnyRoleOrGroup(List.copyOf(META_ONLY_GROUPS))
                && !principal.hasAnyRoleOrGroup(List.of("fn_readers", "fn_editors", "fnp8-reader", "fnp8-editor", "grp_dossierregie", "grp_compliance"));
    }

    private static JsonArray collectPrincipalGroupTokens(GatewayPrincipal principal) {
        JsonArray out = new JsonArray();
        Set<String> seen = new java.util.LinkedHashSet<>();
        for (String g : principal.groups()) {
            addNormalizedGroupToken(g, seen, out);
        }
        for (String r : principal.roles()) {
            addNormalizedGroupToken(r, seen, out);
        }
        return out;
    }

    private static void addNormalizedGroupToken(String raw, Set<String> seen, JsonArray out) {
        if (raw == null || raw.isBlank()) {
            return;
        }
        String trimmed = raw.trim();
        if (seen.add(trimmed)) {
            out.add(trimmed);
        }
        String stripped = trimmed.startsWith("/") ? trimmed.substring(1) : trimmed;
        if (stripped.regionMatches(true, 0, "cn=", 0, 3)) {
            int comma = stripped.indexOf(',');
            String cn = comma > 3 ? stripped.substring(3, comma).trim() : stripped.substring(3).trim();
            if (!cn.isEmpty()) {
                if (seen.add(cn)) {
                    out.add(cn);
                }
                if (seen.add("/" + cn)) {
                    out.add("/" + cn);
                }
            }
        } else if (!stripped.isEmpty()) {
            if (seen.add(stripped)) {
                out.add(stripped);
            }
            if (seen.add("/" + stripped)) {
                out.add("/" + stripped);
            }
        }
    }

    static String buildLuceneWildcardQuery(String raw) {
        if (raw == null || raw.isBlank()) {
            return "*";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > MAX_QUERY_LENGTH) {
            trimmed = trimmed.substring(0, MAX_QUERY_LENGTH).trim();
        }
        String[] parts = trimmed.split("\\s+");
        StringBuilder sb = new StringBuilder();
        int count = 0;
        for (String p : parts) {
            if (count >= MAX_QUERY_TOKENS) {
                break;
            }
            String escaped = escapeLucene(p);
            if (escaped.isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(' ');
            }
            // Avoid leading wildcards (*token*) which force full Lucene term-dictionary scans;
            // match exact analyzed term or fast prefix match instead.
            sb.append('(').append(escaped).append(" OR ").append(escaped).append("*)");
            count++;
        }
        return sb.length() == 0 ? "*" : sb.toString();
    }

    private static String escapeLucene(String token) {
        StringBuilder sb = new StringBuilder(token.length());
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            if ("+-&&||!(){}[]^\"~*?:\\/".indexOf(c) >= 0) {
                sb.append('\\');
            }
            sb.append(c);
        }
        return sb.toString();
    }

    private static void putIfPresent(Map<String, String> target, String key, String value) {
        if (value != null && !value.isBlank()) {
            target.put(key, value);
        }
    }

    private static Instant parseInstant(String iso) {
        if (iso == null || iso.isBlank()) {
            return Instant.EPOCH;
        }
        try {
            return Instant.parse(iso);
        } catch (Exception e) {
            return Instant.EPOCH;
        }
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }
}
