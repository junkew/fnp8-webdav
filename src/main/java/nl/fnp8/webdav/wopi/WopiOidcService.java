package nl.fnp8.webdav.wopi;

import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import org.jboss.logging.Logger;

/**
 * Self-contained Keycloak OIDC Authorization Code client + JWKS RSA signature verifier scoped
 * strictly to {@code /wopi/*} so WebDAV endpoints remain unaffected.
 *
 * <p>Supports non-prod self-signed lab routes, extracts
 * Keycloak {@code realm_access.roles}, client roles, and IBM ISVD/AD {@code groups}, and keeps
 * the user's real Keycloak Bearer {@code access_token} in the server-side session for downstream
 * FileNet GraphQL ACCE validation.
 */
@ApplicationScoped
public class WopiOidcService {

    public static final String SESSION_COOKIE = "FNP8_WOPI_SID";
    private static final Logger LOG = Logger.getLogger(WopiOidcService.class);
    private static final Duration DISCOVERY_TTL = Duration.ofMinutes(10);

    @Inject
    WopiConfig config;

    private final Map<String, OidcSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, Instant> pendingStates = new ConcurrentHashMap<>();

    private volatile HttpClient httpClient;
    private volatile OidcDiscovery cachedDiscovery;
    private volatile Instant discoveryFetchedAt = Instant.EPOCH;
    private volatile Map<String, PublicKey> jwksByKid = Map.of();

    public boolean isConfigured() {
        return config.oidcIssuer().isPresent()
                && !config.oidcIssuer().get().isBlank()
                && config.oidcClientId().isPresent()
                && !config.oidcClientId().get().isBlank();
    }

    public String createLoginRedirectUrl() {
        OidcDiscovery disc = fetchDiscovery();
        pruneStates();
        String state = UUID.randomUUID().toString();
        pendingStates.put(state, Instant.now().plus(Duration.ofMinutes(10)));

        return disc.authorizationEndpoint()
                + "?client_id=" + enc(config.oidcClientId().orElseThrow())
                + "&redirect_uri=" + enc(config.oidcRedirectUri())
                + "&response_type=code"
                + "&scope=" + enc("openid profile email")
                + "&state=" + enc(state);
    }

    public OidcSession completeCallback(String code, String state) {
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("Missing authorization code from Keycloak");
        }
        if (state == null || pendingStates.remove(state) == null) {
            throw new IllegalArgumentException("Invalid or expired OIDC state parameter");
        }

        OidcDiscovery disc = fetchDiscovery();
        StringBuilder form = new StringBuilder();
        form.append("grant_type=authorization_code");
        form.append("&code=").append(enc(code));
        form.append("&redirect_uri=").append(enc(config.oidcRedirectUri()));
        form.append("&client_id=").append(enc(config.oidcClientId().orElseThrow()));
        if (config.oidcClientSecret().isPresent() && !config.oidcClientSecret().get().isBlank()) {
            form.append("&client_secret=").append(enc(config.oidcClientSecret().get()));
        }

        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(disc.tokenEndpoint()))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form.toString(), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> res = client().send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                throw new IllegalStateException("Keycloak token exchange failed (" + res.statusCode() + "): " + res.body());
            }

            JsonObject tokenJson = new JsonObject(res.body());
            String accessToken = tokenJson.getString("access_token");
            String idToken = tokenJson.getString("id_token");
            long expiresIn = tokenJson.getLong("expires_in", 3600L);

            JsonObject accessClaims = verifyJwt(accessToken)
                    .orElseThrow(() -> new IllegalStateException("Keycloak access_token failed JWKS verification"));
            JsonObject idClaims = (idToken != null && !idToken.isBlank())
                    ? verifyJwt(idToken).orElse(new JsonObject())
                    : new JsonObject();

            WopiPrincipal principal = buildPrincipal(accessClaims, idClaims);
            String sessionId = UUID.randomUUID().toString();
            Instant expiresAt = Instant.now().plusSeconds(Math.max(60L, expiresIn));
            OidcSession session = new OidcSession(sessionId, principal, accessToken, idToken, expiresAt, accessClaims);
            sessions.put(sessionId, session);

            LOG.infof("Keycloak OIDC login succeeded: user=%s roles=%s groups=%s canWrite=%s",
                    principal.userId(), principal.roles(), principal.groups(), principal.canWrite());
            return session;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Keycloak token exchange error: " + e.getMessage(), e);
        }
    }

    public Optional<OidcSession> findSession(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return Optional.empty();
        }
        OidcSession session = sessions.get(sessionId);
        if (session == null) {
            return Optional.empty();
        }
        if (session.expiresAt().isBefore(Instant.now())) {
            sessions.remove(sessionId);
            return Optional.empty();
        }
        return Optional.of(session);
    }

    public String logout(String sessionId) {
        OidcSession removed = sessionId != null ? sessions.remove(sessionId) : null;
        if (!isConfigured()) {
            return config.oidcPostLogoutRedirectUri();
        }
        try {
            OidcDiscovery disc = fetchDiscovery();
            if (disc.endSessionEndpoint() != null && !disc.endSessionEndpoint().isBlank()) {
                StringBuilder url = new StringBuilder(disc.endSessionEndpoint());
                url.append("?post_logout_redirect_uri=").append(enc(config.oidcPostLogoutRedirectUri()));
                url.append("&client_id=").append(enc(config.oidcClientId().orElse("")));
                if (removed != null && removed.idToken() != null && !removed.idToken().isBlank()) {
                    url.append("&id_token_hint=").append(enc(removed.idToken()));
                }
                return url.toString();
            }
        } catch (Exception e) {
            LOG.debugf("Could not resolve Keycloak end_session_endpoint: %s", e.getMessage());
        }
        return config.oidcPostLogoutRedirectUri();
    }

    /**
     * Verifies a Keycloak JWT's RSA signature against the realm JWKS, checks {@code exp} and {@code iss},
     * and returns the verified claims JSON.
     */
    public Optional<JsonObject> verifyJwt(String jwt) {
        if (jwt == null || jwt.isBlank()) {
            return Optional.empty();
        }
        String[] parts = jwt.split("\\.");
        if (parts.length != 3) {
            return Optional.empty();
        }
        try {
            JsonObject header = new JsonObject(new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8));
            JsonObject claims = new JsonObject(new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8));
            byte[] signatureBytes = Base64.getUrlDecoder().decode(parts[2]);

            String alg = header.getString("alg", "RS256");
            String kid = header.getString("kid");
            String jcaAlg = switch (alg) {
                case "RS256" -> "SHA256withRSA";
                case "RS384" -> "SHA384withRSA";
                case "RS512" -> "SHA512withRSA";
                default -> null;
            };
            if (jcaAlg == null) {
                LOG.warnf("Unsupported JWT alg: %s", alg);
                return Optional.empty();
            }

            PublicKey key = resolveKey(kid);
            if (key == null) {
                LOG.warnf("No matching JWKS public key found for kid=%s", kid);
                return Optional.empty();
            }

            Signature verifier = Signature.getInstance(jcaAlg);
            verifier.initVerify(key);
            verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!verifier.verify(signatureBytes)) {
                LOG.warn("JWT RSA signature verification failed");
                return Optional.empty();
            }

            long exp = claims.getLong("exp", 0L);
            if (exp > 0 && exp * 1000L <= System.currentTimeMillis()) {
                LOG.warn("JWT is expired");
                return Optional.empty();
            }

            if (config.oidcIssuer().isPresent() && !config.oidcIssuer().get().isBlank()) {
                String expectedIss = stripTrailingSlash(config.oidcIssuer().get().trim());
                String actualIss = stripTrailingSlash(claims.getString("iss", ""));
                if (!expectedIss.equals(actualIss)) {
                    LOG.warnf("JWT issuer mismatch: expected=%s actual=%s", expectedIss, actualIss);
                    return Optional.empty();
                }
            }

            return Optional.of(claims);
        } catch (Exception e) {
            LOG.warnf("JWT verification error: %s", e.getMessage());
            return Optional.empty();
        }
    }

    public WopiPrincipal buildPrincipal(JsonObject accessClaims, JsonObject idClaims) {
        String userId = firstNonBlank(
                accessClaims.getString("preferred_username"),
                idClaims.getString("preferred_username"),
                accessClaims.getString("sub"),
                "keycloak-user"
        );
        String displayName = firstNonBlank(
                accessClaims.getString("name"),
                idClaims.getString("name"),
                accessClaims.getString("email"),
                userId
        );

        Set<String> roles = new LinkedHashSet<>();
        extractRoles(accessClaims, roles);
        extractRoles(idClaims, roles);

        Set<String> groups = new LinkedHashSet<>();
        addStrings(accessClaims.getJsonArray("groups"), groups);
        addStrings(idClaims.getJsonArray("groups"), groups);

        boolean canWrite = hasAnyMatch(roles, groups, config.editorRoles());
        return new WopiPrincipal(userId, displayName, roles, groups, canWrite, "keycloak-oidc");
    }

    public Optional<WopiPrincipal> verifyBearerToken(String jwt) {
        return verifyJwt(jwt).map(claims -> buildPrincipal(claims, new JsonObject()));
    }

    private PublicKey resolveKey(String kid) {
        if (kid != null && jwksByKid.containsKey(kid)) {
            return jwksByKid.get(kid);
        }
        refreshJwks();
        if (kid != null && jwksByKid.containsKey(kid)) {
            return jwksByKid.get(kid);
        }
        return jwksByKid.size() == 1 ? jwksByKid.values().iterator().next() : null;
    }

    private synchronized void refreshJwks() {
        OidcDiscovery disc = fetchDiscovery();
        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(disc.jwksUri()))
                    .timeout(Duration.ofSeconds(8))
                    .GET()
                    .build();
            HttpResponse<String> res = client().send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() != 200) {
                throw new IllegalStateException("Failed fetching JWKS (" + res.statusCode() + ") from " + disc.jwksUri());
            }
            JsonObject jwks = new JsonObject(res.body());
            JsonArray keys = jwks.getJsonArray("keys");
            Map<String, PublicKey> parsed = new ConcurrentHashMap<>();
            if (keys != null) {
                KeyFactory kf = KeyFactory.getInstance("RSA");
                for (int i = 0; i < keys.size(); i++) {
                    JsonObject k = keys.getJsonObject(i);
                    if (!"RSA".equals(k.getString("kty"))) {
                        continue;
                    }
                    String kid = k.getString("kid");
                    String n = k.getString("n");
                    String e = k.getString("e");
                    if (kid == null || n == null || e == null) {
                        continue;
                    }
                    BigInteger mod = new BigInteger(1, Base64.getUrlDecoder().decode(n));
                    BigInteger exp = new BigInteger(1, Base64.getUrlDecoder().decode(e));
                    parsed.put(kid, kf.generatePublic(new RSAPublicKeySpec(mod, exp)));
                }
            }
            jwksByKid = parsed;
            LOG.infof("Loaded %d RSA public key(s) from Keycloak JWKS (%s)", parsed.size(), disc.jwksUri());
        } catch (Exception e) {
            throw new IllegalStateException("Could not load Keycloak JWKS: " + e.getMessage(), e);
        }
    }

    private OidcDiscovery fetchDiscovery() {
        OidcDiscovery current = cachedDiscovery;
        if (current != null && Duration.between(discoveryFetchedAt, Instant.now()).compareTo(DISCOVERY_TTL) < 0) {
            return current;
        }
        synchronized (this) {
            if (cachedDiscovery != null && Duration.between(discoveryFetchedAt, Instant.now()).compareTo(DISCOVERY_TTL) < 0) {
                return cachedDiscovery;
            }
            String issuer = stripTrailingSlash(config.oidcIssuer().orElseThrow(
                    () -> new IllegalStateException("wopi.oidc-issuer is not configured")
            ));
            String url = issuer + "/.well-known/openid-configuration";
            try {
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create(url))
                        .timeout(Duration.ofSeconds(8))
                        .GET()
                        .build();
                HttpResponse<String> res = client().send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (res.statusCode() != 200) {
                    throw new IllegalStateException("Keycloak OIDC discovery returned " + res.statusCode() + " for " + url);
                }
                JsonObject json = new JsonObject(res.body());
                cachedDiscovery = new OidcDiscovery(
                        json.getString("issuer"),
                        json.getString("authorization_endpoint"),
                        json.getString("token_endpoint"),
                        json.getString("jwks_uri"),
                        json.getString("end_session_endpoint")
                );
                discoveryFetchedAt = Instant.now();
                LOG.infof("Loaded Keycloak OIDC discovery from %s", url);
                return cachedDiscovery;
            } catch (Exception e) {
                throw new IllegalStateException("Failed loading Keycloak OIDC discovery from " + url + ": " + e.getMessage(), e);
            }
        }
    }

    public HttpClient client() {
        HttpClient existing = httpClient;
        if (existing != null) {
            return existing;
        }
        synchronized (this) {
            if (httpClient == null) {
                HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5));
                if (config.oidcDisableSslVerification()) {
                    builder.sslContext(createTrustAllSslContext());
                    SSLParameters params = new SSLParameters();
                    params.setEndpointIdentificationAlgorithm("");
                    builder.sslParameters(params);
                }
                httpClient = builder.build();
            }
            return httpClient;
        }
    }

    private static SSLContext createTrustAllSslContext() {
        try {
            TrustManager[] trustAll = {
                    new X509TrustManager() {
                        @Override
                        public X509Certificate[] getAcceptedIssuers() {
                            return new X509Certificate[0];
                        }

                        @Override
                        public void checkClientTrusted(X509Certificate[] c, String a) {
                        }

                        @Override
                        public void checkServerTrusted(X509Certificate[] c, String a) {
                        }
                    }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new SecureRandom());
            return sc;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed initializing trust-all SSLContext for non-prod OIDC", e);
        }
    }

    private void extractRoles(JsonObject claims, Set<String> out) {
        if (claims == null) {
            return;
        }
        JsonObject realmAccess = claims.getJsonObject("realm_access");
        if (realmAccess != null) {
            addStrings(realmAccess.getJsonArray("roles"), out);
        }
        JsonObject resourceAccess = claims.getJsonObject("resource_access");
        if (resourceAccess != null && config.oidcClientId().isPresent()) {
            JsonObject clientAccess = resourceAccess.getJsonObject(config.oidcClientId().get());
            if (clientAccess != null) {
                addStrings(clientAccess.getJsonArray("roles"), out);
            }
        }
        addStrings(claims.getJsonArray("roles"), out);
    }

    private static boolean hasAnyMatch(Set<String> roles, Set<String> groups, List<String> allowed) {
        if (allowed == null || allowed.isEmpty()) {
            return false;
        }
        for (String target : allowed) {
            String norm = target.trim().toLowerCase(Locale.ROOT);
            for (String r : roles) {
                if (r.trim().toLowerCase(Locale.ROOT).equals(norm)) {
                    return true;
                }
            }
            for (String g : groups) {
                String gl = g.trim().toLowerCase(Locale.ROOT);
                if (gl.equals(norm) || gl.equals("/" + norm) || gl.startsWith("cn=" + norm + ",")) {
                    return true;
                }
            }
        }
        return false;
    }

    private static void addStrings(JsonArray arr, Set<String> out) {
        if (arr == null) {
            return;
        }
        for (int i = 0; i < arr.size(); i++) {
            String v = arr.getString(i);
            if (v != null && !v.isBlank()) {
                out.add(v);
            }
        }
    }

    private void pruneStates() {
        Instant now = Instant.now();
        pendingStates.entrySet().removeIf(e -> e.getValue().isBefore(now));
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v;
            }
        }
        return "";
    }

    private static String stripTrailingSlash(String s) {
        return s != null && s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }

    private static String enc(String s) {
        return URLEncoder.encode(s == null ? "" : s, StandardCharsets.UTF_8);
    }

    public record OidcDiscovery(
            String issuer,
            String authorizationEndpoint,
            String tokenEndpoint,
            String jwksUri,
            String endSessionEndpoint
    ) {
    }

    public record OidcSession(
            String sessionId,
            WopiPrincipal principal,
            String accessToken,
            String idToken,
            Instant expiresAt,
            JsonObject rawClaims
    ) {
    }
}
