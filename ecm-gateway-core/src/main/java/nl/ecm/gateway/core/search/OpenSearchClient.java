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

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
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
    private static final Set<String> ADMIN_BYPASS_GROUPS = Set.of(
            "admin", "p8admins", "grp_platformadmins", "grp_compliance", "fnp8-admin"
    );

    @Inject
    GatewayConfig config;

    private volatile HttpClient httpClient;
    private volatile boolean indexEnsured;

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
        synchronized (this) {
            if (indexEnsured) {
                return;
            }
            try {
                HttpResponse<String> head = sendServiceRequest("HEAD", "/" + urlEncode(indexName()), null);
                if (head.statusCode() == 200) {
                    indexEnsured = true;
                    return;
                }
                JsonObject mapping = new JsonObject()
                        .put("settings", new JsonObject()
                                .put("number_of_shards", 1)
                                .put("number_of_replicas", 0))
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
                                ));
                HttpResponse<String> created = sendServiceRequest("PUT", "/" + urlEncode(indexName()), mapping.encode());
                if (created.statusCode() >= 200 && created.statusCode() < 300) {
                    LOG.info("Created OpenSearch index '{}' with ECM DLS/FLS mappings", indexName());
                    indexEnsured = true;
                } else {
                    LOG.warn("Failed creating OpenSearch index '{}': HTTP {} {}",
                            indexName(), created.statusCode(), created.body());
                }
            } catch (Exception e) {
                LOG.warn("OpenSearch ensureIndex failed: {}", e.getMessage());
            }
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

    public void deleteByPath(DavPath path) {
        if (!isEnabled() || path == null) {
            return;
        }
        try {
            JsonObject body = new JsonObject().put("query", new JsonObject()
                    .put("bool", new JsonObject().put("should", new JsonArray()
                            .add(new JsonObject().put("term", new JsonObject().put("path.keyword", path.value())))
                            .add(new JsonObject().put("prefix", new JsonObject().put("path.keyword",
                                    path.isRoot() ? "/" : path.value() + "/"))))));
            sendServiceRequest("POST", "/" + urlEncode(indexName()) + "/_delete_by_query?conflicts=proceed", body.encode());
        } catch (Exception e) {
            LOG.debug("OpenSearch deleteByPath({}) failed: {}", path, e.getMessage());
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
        ensureIndex();
        long startNs = System.nanoTime();
        String query = rawQuery == null ? "" : rawQuery.trim();
        int capped = Math.max(1, Math.min(limit, 200));

        JsonArray must = new JsonArray().add(new JsonObject()
                .put("query_string", new JsonObject()
                        .put("query", buildLuceneWildcardQuery(query))
                        .put("fields", new JsonArray()
                                .add("name^5")
                                .add("zaakNummer^4")
                                .add("documentType^3")
                                .add("path^2")
                                .add("content_text^2")
                                .add("owner")
                                .add("creator")
                                .add("vertrouwelijkheid")
                                .add("documentStatus"))
                        .put("default_operator", "AND")
                        .put("lenient", true)));

        JsonArray filters = new JsonArray();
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

        boolean forwardOidcJwt = principal != null
                && principal.isKeycloakOidc()
                && principal.bearerToken() != null
                && !principal.bearerToken().isBlank();

        // When no Keycloak JWT is forwarded (Basic/dev mode), enforce equivalent DLS in the query
        if (!forwardOidcJwt && !hasAdminBypass(principal)) {
            JsonArray allowedTerms = new JsonArray().add("#AUTHENTICATED-USERS");
            JsonArray allowedGroups = new JsonArray();
            if (principal != null) {
                allowedTerms.add("user:" + principal.userId().toLowerCase(Locale.ROOT));
                allowedTerms.add("user:" + principal.userId());
                for (String g : principal.groups()) {
                    allowedGroups.add(g);
                }
                for (String r : principal.roles()) {
                    allowedGroups.add(r);
                }
            }
            JsonArray aclShould = new JsonArray()
                    .add(new JsonObject().put("terms", new JsonObject().put("allowed_principals", allowedTerms)));
            if (!allowedGroups.isEmpty()) {
                aclShould.add(new JsonObject().put("terms", new JsonObject().put("allowed_groups", allowedGroups)));
            }
            filters.add(new JsonObject().put("bool", new JsonObject()
                    .put("should", aclShould)
                    .put("minimum_should_match", 1)));
        }

        JsonObject searchBody = new JsonObject()
                .put("size", capped)
                .put("_source", new JsonObject().put("excludes", new JsonArray().add("content_text")))
                .put("highlight", new JsonObject()
                        .put("fields", new JsonObject()
                                .put("name", new JsonObject())
                                .put("content_text", new JsonObject().put("fragment_size", 140).put("number_of_fragments", 1))))
                .put("query", new JsonObject().put("bool", new JsonObject()
                        .put("must", must)
                        .put("filter", filters)));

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
        return sendRaw(method, path, jsonBody, auth);
    }

    private HttpResponse<String> sendBearerRequest(String method, String path, String jsonBody, String jwt) throws Exception {
        String token = jwt.trim();
        String auth = token.regionMatches(true, 0, "Bearer ", 0, 7) ? token : "Bearer " + token;
        return sendRaw(method, path, jsonBody, auth);
    }

    private HttpResponse<String> sendRaw(String method, String path, String jsonBody, String authHeader) throws Exception {
        HttpRequest.BodyPublisher pub = jsonBody == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(jsonBody, StandardCharsets.UTF_8);
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create(baseUrl() + path))
                .timeout(Duration.ofSeconds(20))
                .header("Authorization", authHeader)
                .method(method, pub);
        if (jsonBody != null) {
            req.header("Content-Type", "application/json; charset=utf-8");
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
        // Convenient local dev fallback: read OPENSEARCH_ADMIN_PASSWORD from gitignored .env.opensearch
        for (Path candidate : List.of(Path.of(".env.opensearch"), Path.of("..", ".env.opensearch"))) {
            if (Files.isRegularFile(candidate)) {
                try {
                    for (String line : Files.readAllLines(candidate, StandardCharsets.UTF_8)) {
                        if (line.startsWith("OPENSEARCH_ADMIN_PASSWORD=")) {
                            return line.substring("OPENSEARCH_ADMIN_PASSWORD=".length()).trim();
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        return "admin";
    }

    private HttpClient client() {
        HttpClient existing = httpClient;
        if (existing != null) {
            return existing;
        }
        synchronized (this) {
            if (httpClient == null) {
                HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
                SSLContext ssl = buildPemTrustSslContext();
                if (ssl != null) {
                    builder.sslContext(ssl);
                }
                httpClient = builder.build();
            }
            return httpClient;
        }
    }

    private SSLContext buildPemTrustSslContext() {
        Path caPath = resolveCaCertPath();
        if (caPath == null || !Files.isRegularFile(caPath)) {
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

    private static boolean hasAdminBypass(GatewayPrincipal principal) {
        if (principal == null) {
            return true;
        }
        if (principal.authType() == GatewayPrincipal.AuthType.SERVICE_ACCOUNT
                || principal.authType() == GatewayPrincipal.AuthType.DEV_PERSONA) {
            return true;
        }
        String uid = principal.userId().toLowerCase(Locale.ROOT);
        if ("p8admin".equals(uid) || "admin".equals(uid)) {
            return true;
        }
        for (String g : principal.groups()) {
            if (ADMIN_BYPASS_GROUPS.contains(g.toLowerCase(Locale.ROOT).replaceFirst("^/", ""))) {
                return true;
            }
        }
        for (String r : principal.roles()) {
            if (ADMIN_BYPASS_GROUPS.contains(r.toLowerCase(Locale.ROOT).replaceFirst("^/", ""))) {
                return true;
            }
        }
        return false;
    }

    private static String buildLuceneWildcardQuery(String raw) {
        String[] parts = raw.trim().split("\\s+");
        StringBuilder sb = new StringBuilder();
        for (String p : parts) {
            String escaped = escapeLucene(p);
            if (escaped.isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(' ');
            }
            sb.append('*').append(escaped).append('*');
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
