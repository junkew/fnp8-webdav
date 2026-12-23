package nl.ecm.gateway.security.oidc;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import nl.ecm.gateway.core.config.RuntimeMode;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.security.RedirectUrlValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keycloak / OpenID Connect Authorization Code Flow client delegating cryptographic JWT
 * verification to {@link JwksJwtVerifier} and session storage to {@link OidcSessionStore}.
 */
@ApplicationScoped
public class KeycloakOidcClient {

    public static final String SESSION_COOKIE = "FNP8_WOPI_SID";
    private static final Logger LOG = LoggerFactory.getLogger(KeycloakOidcClient.class);
    private static final Duration DISCOVERY_TTL = Duration.ofMinutes(10);

    @Inject
    WopiConfig config;

    @Inject
    JwksJwtVerifier jwtVerifier;

    @Inject
    OidcSessionStore sessionStore;

    private volatile HttpClient httpClient;
    private volatile OidcDiscovery cachedDiscovery;
    private volatile Instant discoveryFetchedAt = Instant.EPOCH;

    public boolean isConfigured() {
        return config.oidcIssuer().isPresent()
                && !config.oidcIssuer().get().isBlank()
                && config.oidcClientId().isPresent()
                && !config.oidcClientId().get().isBlank();
    }

    public String createLoginRedirectUrl() {
        RedirectUrlValidator.validateOidcRedirectConfigUri(config.oidcRedirectUri(), "wopi.oidc-redirect-uri");
        OidcDiscovery disc = fetchDiscovery();
        String issuer = config.oidcIssuer().orElseThrow();
        String authEndpoint = RedirectUrlValidator.requireTrustedExternalUrl(
                disc.authorizationEndpoint(), issuer, "OIDC authorization_endpoint"
        );
        String state = sessionStore.createState();
        return authEndpoint
                + "?client_id=" + enc(config.oidcClientId().orElseThrow())
                + "&redirect_uri=" + enc(config.oidcRedirectUri())
                + "&response_type=code"
                + "&scope=" + enc("openid profile email")
                + "&state=" + enc(state);
    }

    public OidcSessionStore.OidcSession completeCallback(String code, String state) {
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("Missing authorization code from OIDC provider");
        }
        if (!sessionStore.consumeState(state)) {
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

            HttpResponse<String> res = httpClient().send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                throw new IllegalStateException("OIDC token exchange failed (" + res.statusCode() + "): " + res.body());
            }

            JsonObject tokenJson = new JsonObject(res.body());
            String accessToken = tokenJson.getString("access_token");
            String idToken = tokenJson.getString("id_token");
            long expiresIn = tokenJson.getLong("expires_in", 3600L);

            JsonObject accessClaims = verifyJwt(accessToken)
                    .orElseThrow(() -> new IllegalStateException("OIDC access_token failed JWKS verification"));
            JsonObject idClaims = (idToken != null && !idToken.isBlank())
                    ? verifyJwt(idToken).orElse(new JsonObject())
                    : new JsonObject();

            GatewayPrincipal principal = buildPrincipal(accessClaims, idClaims, accessToken);
            Instant expiresAt = Instant.now().plusSeconds(Math.max(60L, expiresIn));
            OidcSessionStore.OidcSession session = sessionStore.putSession(
                    principal, accessToken, idToken, expiresAt, accessClaims
            );

            LOG.info("OIDC login succeeded: user={} roles={} groups={}",
                    principal.userId(), principal.roles(), principal.groups());
            return session;
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("OIDC token exchange error: " + e.getMessage(), e);
        }
    }

    public Optional<OidcSessionStore.OidcSession> findSession(String sessionId) {
        return sessionStore.find(sessionId);
    }

    public String logout(String sessionId) {
        OidcSessionStore.OidcSession removed = sessionStore.remove(sessionId);
        String postLogout = RedirectUrlValidator.requireSafeRedirect(
                config.oidcPostLogoutRedirectUri(),
                "wopi.oidc-post-logout-redirect-uri",
                config.oidcPostLogoutRedirectUri()
        );
        if (!isConfigured()) {
            return postLogout;
        }
        try {
            OidcDiscovery disc = fetchDiscovery();
            if (disc.endSessionEndpoint() != null && !disc.endSessionEndpoint().isBlank()) {
                String safeEndSession = RedirectUrlValidator.requireTrustedExternalUrl(
                        disc.endSessionEndpoint(),
                        config.oidcIssuer().orElse(""),
                        "OIDC end_session_endpoint"
                );
                StringBuilder url = new StringBuilder(safeEndSession);
                url.append("?post_logout_redirect_uri=").append(enc(postLogout));
                url.append("&client_id=").append(enc(config.oidcClientId().orElse("")));
                if (removed != null && removed.idToken() != null && !removed.idToken().isBlank()) {
                    url.append("&id_token_hint=").append(enc(removed.idToken()));
                }
                return url.toString();
            }
        } catch (Exception e) {
            LOG.debug("Could not resolve OIDC end_session_endpoint: {}", e.getMessage());
        }
        return postLogout;
    }

    public Optional<GatewayPrincipal> verifyBearerToken(String jwt) {
        return verifyJwt(jwt).map(claims -> buildPrincipal(claims, new JsonObject(), jwt));
    }

    public Optional<JsonObject> verifyJwt(String jwt) {
        String expectedIssuer = config.oidcIssuer().orElse(null);
        return jwtVerifier.verify(
                jwt,
                expectedIssuer,
                isConfigured() ? () -> fetchDiscovery().jwksUri() : null,
                httpClient()
        );
    }

    public GatewayPrincipal buildPrincipal(JsonObject accessClaims, JsonObject idClaims, String rawBearerToken) {
        String userId = firstNonBlank(
                accessClaims.getString("preferred_username"),
                idClaims.getString("preferred_username"),
                accessClaims.getString("sub"),
                "oidc-user"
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
        // Support IBM ISVD / LDAP Group Mapper claims (memberOf / isvd_groups)
        addStrings(accessClaims.getJsonArray("memberOf"), groups);
        addStrings(idClaims.getJsonArray("memberOf"), groups);
        addStrings(accessClaims.getJsonArray("isvd_groups"), groups);
        addStrings(idClaims.getJsonArray("isvd_groups"), groups);

        return GatewayPrincipal.oidc(userId, displayName, roles, groups, rawBearerToken);
    }

    public HttpClient httpClient() {
        HttpClient existing = httpClient;
        if (existing != null) {
            return existing;
        }
        synchronized (this) {
            if (httpClient == null) {
                HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5));
                // Strictly refuse trust-all TLS in LaunchMode.NORMAL even if misconfigured
                if (config.oidcDisableSslVerification() && !RuntimeMode.current().isProduction()) {
                    builder.sslContext(createNonProdTrustAllSslContext());
                    SSLParameters params = new SSLParameters();
                    params.setEndpointIdentificationAlgorithm("");
                    builder.sslParameters(params);
                }
                httpClient = builder.build();
            }
            return httpClient;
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
                HttpResponse<String> res = httpClient().send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                if (res.statusCode() != 200) {
                    throw new IllegalStateException("OIDC discovery returned " + res.statusCode() + " for " + url);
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
                LOG.info("Loaded OIDC discovery from {}", url);
                return cachedDiscovery;
            } catch (Exception e) {
                throw new IllegalStateException("Failed loading OIDC discovery from " + url + ": " + e.getMessage(), e);
            }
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

    private static SSLContext createNonProdTrustAllSslContext() {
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
            throw new IllegalStateException("Failed initializing non-prod SSLContext", e);
        }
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
}
