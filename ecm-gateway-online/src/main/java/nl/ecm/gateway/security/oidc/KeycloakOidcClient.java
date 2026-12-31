package nl.ecm.gateway.security.oidc;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.security.RedirectUrlValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keycloak / OpenID Connect Authorization Code Flow + PKCE (RFC 7636 S256) + {@code nonce} +
 * browser-state binding + silent {@code refresh_token} renewal client delegating cryptographic JWT
 * verification to {@link JwksJwtVerifier} and session storage to {@link OidcSessionStore}.
 */
@ApplicationScoped
public class KeycloakOidcClient {

    public static final String SESSION_COOKIE = "FNP8_WOPI_SID";
    private static final Logger LOG = LoggerFactory.getLogger(KeycloakOidcClient.class);
    private static final Duration DISCOVERY_TTL = Duration.ofMinutes(10);
    private static final Duration REFRESH_SKEW = Duration.ofSeconds(15);
    private static final long DEFAULT_REFRESH_FALLBACK_TTL_SECONDS = 1800L;
    private static final long DEFAULT_MAX_SESSION_TTL_SECONDS = 28_800L;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    @Inject
    WopiConfig config;

    @Inject
    JwksJwtVerifier jwtVerifier;

    @Inject
    OidcSessionStore sessionStore;

    @Inject
    WebDavTokenStore webDavTokenStore;

    private final ReentrantLock clientLock = new ReentrantLock();
    private final ReentrantLock discoveryLock = new ReentrantLock();
    private final Cache<String, ReentrantLock> refreshLocks = Caffeine.newBuilder()
            .maximumSize(4096)
            .expireAfterAccess(Duration.ofMinutes(15))
            .build();
    private volatile HttpClient httpClient;
    private volatile OidcDiscovery cachedDiscovery;
    private volatile Instant discoveryFetchedAt = Instant.EPOCH;
    private volatile String testIssuerOverride;
    private volatile String testClientIdOverride;
    private volatile OidcDiscovery testDiscoveryOverride;

    public void setOidcTestOverrides(String issuer, String clientId, OidcDiscovery discovery) {
        if (RuntimeMode.current().isProduction()) {
            throw new IllegalStateException("Test OIDC overrides are forbidden in production");
        }
        this.testIssuerOverride = issuer;
        this.testClientIdOverride = clientId;
        this.testDiscoveryOverride = discovery;
    }

    public boolean isConfigured() {
        String issuer = effectiveIssuer();
        String clientId = effectiveClientId();
        return issuer != null && !issuer.isBlank() && clientId != null && !clientId.isBlank();
    }

    public String createLoginRedirectUrl() {
        return createLoginRedirectUrl(null);
    }

    public String createLoginRedirectUrl(String browserBindingToken) {
        RedirectUrlValidator.validateOidcRedirectConfigUri(config.oidcRedirectUri(), "wopi.oidc-redirect-uri");
        OidcDiscovery disc = fetchDiscovery();
        String issuer = requireIssuer();
        String authEndpoint = RedirectUrlValidator.requireTrustedExternalUrl(
                disc.authorizationEndpoint(), issuer, "OIDC authorization_endpoint"
        );
        String codeVerifier = generateRandomToken(32);
        String codeChallenge = sha256Base64Url(codeVerifier);
        String nonce = generateRandomToken(24);
        String bindingHash = browserBindingToken != null && !browserBindingToken.isBlank()
                ? sha256Hex(browserBindingToken)
                : null;
        String state = sessionStore.createState(codeVerifier, nonce, bindingHash);
        return authEndpoint
                + "?client_id=" + enc(requireClientId())
                + "&redirect_uri=" + enc(config.oidcRedirectUri())
                + "&response_type=code"
                + "&scope=" + enc("openid profile email")
                + "&state=" + enc(state)
                + "&nonce=" + enc(nonce)
                + "&code_challenge=" + enc(codeChallenge)
                + "&code_challenge_method=S256";
    }

    public OidcSessionStore.OidcSession completeCallback(String code, String state) {
        return completeCallback(code, state, null);
    }

    public OidcSessionStore.OidcSession completeCallback(String code, String state, String browserBindingToken) {
        if (code == null || code.isBlank()) {
            throw new IllegalArgumentException("Missing authorization code from OIDC provider");
        }
        OidcSessionStore.OidcStateEntry stateEntry = sessionStore.consumeStateEntry(state)
                .orElseThrow(() -> new IllegalArgumentException("Invalid or expired OIDC state parameter"));

        if (stateEntry.bindingHash() != null && !stateEntry.bindingHash().isBlank()) {
            String actualHash = (browserBindingToken == null || browserBindingToken.isBlank())
                    ? ""
                    : sha256Hex(browserBindingToken);
            if (!MessageDigest.isEqual(
                    stateEntry.bindingHash().getBytes(StandardCharsets.UTF_8),
                    actualHash.getBytes(StandardCharsets.UTF_8))) {
                throw new IllegalArgumentException("OIDC login state browser binding mismatch (possible Login CSRF)");
            }
        }

        OidcDiscovery disc = fetchDiscovery();
        String issuer = requireIssuer();
        String trustedTokenEndpoint = RedirectUrlValidator.requireTrustedExternalUrl(
                disc.tokenEndpoint(), issuer, "OIDC token_endpoint"
        );

        StringBuilder form = new StringBuilder();
        form.append("grant_type=authorization_code");
        form.append("&code=").append(enc(code));
        form.append("&redirect_uri=").append(enc(config.oidcRedirectUri()));
        form.append("&client_id=").append(enc(requireClientId()));
        if (stateEntry.codeVerifier() != null && !stateEntry.codeVerifier().isBlank()) {
            form.append("&code_verifier=").append(enc(stateEntry.codeVerifier()));
        }
        if (config.oidcClientSecret().isPresent() && !config.oidcClientSecret().get().isBlank()) {
            form.append("&client_secret=").append(enc(config.oidcClientSecret().get()));
        }

        try {
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(trustedTokenEndpoint))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form.toString(), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> res = httpClient().send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                LOG.warn("OIDC token exchange failed with HTTP {}", res.statusCode());
                throw new IllegalStateException("OIDC token exchange failed (HTTP " + res.statusCode() + ")");
            }

            JsonObject tokenJson = new JsonObject(res.body());
            String accessToken = tokenJson.getString("access_token");
            String idToken = tokenJson.getString("id_token");
            String refreshToken = nonBlankOrNull(tokenJson.getString("refresh_token"));
            long expiresIn = tokenJson.getLong("expires_in", 3600L);

            JsonObject accessClaims = verifyJwt(accessToken)
                    .orElseThrow(() -> new IllegalStateException("OIDC access_token failed JWKS verification"));

            // Fail-closed: if an id_token is present, it MUST pass cryptographic verification + nonce check
            JsonObject idClaims = new JsonObject();
            if (idToken != null && !idToken.isBlank()) {
                idClaims = verifyJwt(idToken)
                        .orElseThrow(() -> new IllegalStateException("OIDC id_token failed JWKS verification"));
                if (stateEntry.nonce() != null && !stateEntry.nonce().isBlank()) {
                    String tokenNonce = idClaims.getString("nonce", "");
                    if (!stateEntry.nonce().equals(tokenNonce)) {
                        throw new IllegalStateException("OIDC id_token nonce mismatch");
                    }
                }
            }

            GatewayPrincipal principal = buildPrincipal(accessClaims, idClaims, accessToken);
            Instant now = Instant.now();
            Instant accessTokenExpiresAt = computeAccessTokenExpiry(now, expiresIn, accessClaims);
            Instant sessionExpiresAt = computeSessionExpiry(now, accessTokenExpiresAt, refreshToken, tokenJson);

            OidcSessionStore.OidcSession session = sessionStore.putSession(
                    principal, accessToken, idToken, refreshToken, accessTokenExpiresAt, sessionExpiresAt, accessClaims
            );

            LOG.info("OIDC login succeeded: user={} roles={} groups={} accessTtl={}s sessionTtl={}s refreshEnabled={}",
                    principal.userId(),
                    principal.roles(),
                    principal.groups(),
                    Math.max(0L, Duration.between(now, accessTokenExpiresAt).toSeconds()),
                    Math.max(0L, Duration.between(now, sessionExpiresAt).toSeconds()),
                    refreshToken != null);
            return session;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("OIDC token exchange interrupted", e);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("OIDC token exchange error", e);
        }
    }

    /**
     * Looks up an active OIDC browser session and transparently renews its short-lived
     * {@code access_token} via {@code grant_type=refresh_token} (single-flight per session)
     * before or immediately after the access token expires.
     */
    public Optional<OidcSessionStore.OidcSession> findSession(String sessionId) {
        Optional<OidcSessionStore.OidcSession> found = sessionStore.find(sessionId);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        OidcSessionStore.OidcSession session = found.get();
        Instant now = Instant.now();
        if (!session.isAccessTokenExpiringSoon(now, REFRESH_SKEW)) {
            return found;
        }
        if (session.refreshToken() == null || session.refreshToken().isBlank() || !isConfigured()) {
            if (session.accessTokenExpiresAt() != null && !session.accessTokenExpiresAt().isAfter(now)) {
                sessionStore.remove(sessionId);
                return Optional.empty();
            }
            return found;
        }
        return refreshSessionSingleFlight(sessionId);
    }

    private Optional<OidcSessionStore.OidcSession> refreshSessionSingleFlight(String sessionId) {
        ReentrantLock lock = refreshLocks.get(sessionId, k -> new ReentrantLock());
        lock.lock();
        try {
            // Re-read after acquiring lock (another thread or OpenShift pod may have already refreshed it)
            Optional<OidcSessionStore.OidcSession> latestOpt = sessionStore.find(sessionId);
            if (latestOpt.isEmpty()) {
                return Optional.empty();
            }
            OidcSessionStore.OidcSession latest = latestOpt.get();
            Instant now = Instant.now();
            if (!latest.isAccessTokenExpiringSoon(now, REFRESH_SKEW)) {
                return latestOpt;
            }
            if (latest.refreshToken() == null || latest.refreshToken().isBlank()) {
                if (latest.accessTokenExpiresAt() != null && !latest.accessTokenExpiresAt().isAfter(now)) {
                    sessionStore.remove(sessionId);
                    return Optional.empty();
                }
                return latestOpt;
            }
            return performRefreshTokenExchange(latest);
        } finally {
            lock.unlock();
        }
    }

    private Optional<OidcSessionStore.OidcSession> performRefreshTokenExchange(OidcSessionStore.OidcSession session) {
        try {
            OidcDiscovery disc = fetchDiscovery();
            String issuer = requireIssuer();
            String trustedTokenEndpoint = RedirectUrlValidator.requireTrustedExternalUrl(
                    disc.tokenEndpoint(), issuer, "OIDC token_endpoint"
            );

            StringBuilder form = new StringBuilder();
            form.append("grant_type=refresh_token");
            form.append("&refresh_token=").append(enc(session.refreshToken()));
            form.append("&client_id=").append(enc(requireClientId()));
            if (config.oidcClientSecret().isPresent() && !config.oidcClientSecret().get().isBlank()) {
                form.append("&client_secret=").append(enc(config.oidcClientSecret().get()));
            }

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(trustedTokenEndpoint))
                    .timeout(Duration.ofSeconds(10))
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(form.toString(), StandardCharsets.UTF_8))
                    .build();

            HttpResponse<String> res = httpClient().send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() == 400 || res.statusCode() == 401) {
                LOG.info("OIDC refresh_token rejected by IdP (HTTP {}) for user={}; terminating session",
                        res.statusCode(), session.principal().userId());
                sessionStore.remove(session.sessionId());
                refreshLocks.invalidate(session.sessionId());
                return Optional.empty();
            }
            if (res.statusCode() < 200 || res.statusCode() >= 300) {
                LOG.warn("OIDC refresh_token exchange returned transient HTTP {} for user={}",
                        res.statusCode(), session.principal().userId());
                return fallbackIfAccessStillValid(session);
            }

            JsonObject tokenJson = new JsonObject(res.body());
            String newAccessToken = nonBlankOrNull(tokenJson.getString("access_token"));
            if (newAccessToken == null) {
                LOG.warn("OIDC refresh response omitted access_token for user={}", session.principal().userId());
                return fallbackIfAccessStillValid(session);
            }
            String newIdToken = nonBlankOrNull(tokenJson.getString("id_token"));
            String effectiveIdToken = newIdToken != null ? newIdToken : session.idToken();
            String rotatedRefreshToken = nonBlankOrNull(tokenJson.getString("refresh_token"));
            String effectiveRefreshToken = rotatedRefreshToken != null ? rotatedRefreshToken : session.refreshToken();
            long expiresIn = tokenJson.getLong("expires_in", 3600L);

            Optional<JsonObject> verifiedAccess = verifyJwt(newAccessToken);
            if (verifiedAccess.isEmpty()) {
                LOG.warn("Refreshed OIDC access_token failed JWKS verification for user={}", session.principal().userId());
                sessionStore.remove(session.sessionId());
                refreshLocks.invalidate(session.sessionId());
                return Optional.empty();
            }
            JsonObject idClaims = new JsonObject();
            if (newIdToken != null) {
                Optional<JsonObject> verifiedId = verifyJwt(newIdToken);
                if (verifiedId.isEmpty()) {
                    LOG.warn("Refreshed OIDC id_token failed JWKS verification for user={}", session.principal().userId());
                    sessionStore.remove(session.sessionId());
                    refreshLocks.invalidate(session.sessionId());
                    return Optional.empty();
                }
                idClaims = verifiedId.get();
            }

            GatewayPrincipal refreshedPrincipal = buildPrincipal(verifiedAccess.get(), idClaims, newAccessToken);
            Instant now = Instant.now();
            Instant newAccessExp = computeAccessTokenExpiry(now, expiresIn, verifiedAccess.get());
            Instant newSessionExp = computeSessionExpiry(now, newAccessExp, effectiveRefreshToken, tokenJson);

            OidcSessionStore.OidcSession updated = sessionStore.updateSession(
                    session.sessionId(),
                    refreshedPrincipal,
                    newAccessToken,
                    effectiveIdToken,
                    effectiveRefreshToken,
                    newAccessExp,
                    newSessionExp,
                    verifiedAccess.get()
            );
            LOG.info("Silently refreshed OIDC access_token for user={} (accessTtl={}s, sessionTtl={}s, rotatedRefresh={})",
                    refreshedPrincipal.userId(),
                    Math.max(0L, Duration.between(now, newAccessExp).toSeconds()),
                    Math.max(0L, Duration.between(now, newSessionExp).toSeconds()),
                    rotatedRefreshToken != null);
            return Optional.of(updated);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return fallbackIfAccessStillValid(session);
        } catch (Exception e) {
            LOG.warn("OIDC refresh_token exchange error for user={}: {}",
                    session.principal().userId(), e.getMessage());
            return fallbackIfAccessStillValid(session);
        }
    }

    private Optional<OidcSessionStore.OidcSession> fallbackIfAccessStillValid(OidcSessionStore.OidcSession session) {
        if (session.accessTokenExpiresAt() != null && session.accessTokenExpiresAt().isAfter(Instant.now())) {
            return Optional.of(session);
        }
        return Optional.empty();
    }

    private Instant computeAccessTokenExpiry(Instant now, long expiresIn, JsonObject accessClaims) {
        Instant fromExpiresIn = now.plusSeconds(Math.max(5L, expiresIn));
        Long jwtExpSec = accessClaims.getLong("exp");
        Instant fromJwtExp = (jwtExpSec != null && jwtExpSec > 0) ? Instant.ofEpochSecond(jwtExpSec) : fromExpiresIn;
        return fromJwtExp.isBefore(fromExpiresIn) ? fromJwtExp : fromExpiresIn;
    }

    private Instant computeSessionExpiry(
            Instant now,
            Instant accessTokenExpiresAt,
            String refreshToken,
            JsonObject tokenJson
    ) {
        if (refreshToken == null || refreshToken.isBlank()) {
            return accessTokenExpiresAt;
        }
        long maxSessionSec = (config != null && config.oidcSessionMaxTtlSeconds() > 0L)
                ? config.oidcSessionMaxTtlSeconds()
                : DEFAULT_MAX_SESSION_TTL_SECONDS;
        Long refreshExpiresIn = tokenJson.getLong("refresh_expires_in");
        long effectiveRefreshSec;
        if (refreshExpiresIn == null) {
            effectiveRefreshSec = Math.min(DEFAULT_REFRESH_FALLBACK_TTL_SECONDS, maxSessionSec);
        } else if (refreshExpiresIn <= 0L) {
            // Keycloak uses refresh_expires_in=0 for non-expiring offline refresh tokens
            effectiveRefreshSec = maxSessionSec;
        } else {
            effectiveRefreshSec = Math.min(refreshExpiresIn, maxSessionSec);
        }
        Instant candidate = now.plusSeconds(Math.max(60L, effectiveRefreshSec));
        return candidate.isBefore(accessTokenExpiresAt) ? accessTokenExpiresAt : candidate;
    }

    public String logout(String sessionId) {
        OidcSessionStore.OidcSession removed = sessionStore.remove(sessionId);
        if (sessionId != null && !sessionId.isBlank()) {
            refreshLocks.invalidate(sessionId);
        }
        webDavTokenStore.revokeBySessionId(sessionId);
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
                        requireIssuer(),
                        "OIDC end_session_endpoint"
                );
                StringBuilder url = new StringBuilder(safeEndSession);
                url.append("?post_logout_redirect_uri=").append(enc(postLogout));
                url.append("&client_id=").append(enc(requireClientId()));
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
        String expectedIssuer = effectiveIssuer();
        String expectedAudience = effectiveClientId();
        return jwtVerifier.verify(
                jwt,
                expectedIssuer,
                expectedAudience,
                isConfigured() ? () -> {
                    OidcDiscovery disc = fetchDiscovery();
                    return RedirectUrlValidator.requireTrustedExternalUrl(
                            disc.jwksUri(), requireIssuer(), "OIDC jwks_uri"
                    );
                } : null,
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
        clientLock.lock();
        try {
            if (httpClient == null) {
                HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5));
                if (config.oidcDisableSslVerification() && !RuntimeMode.current().isProduction()) {
                    LOG.warn("wopi.oidc-disable-ssl-verification is ignored; "
                            + "configure a trusted CA in the JVM truststore for verified OIDC TLS.");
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

    private OidcDiscovery fetchDiscovery() {
        OidcDiscovery testOverride = testDiscoveryOverride;
        if (testOverride != null && !RuntimeMode.current().isProduction()) {
            return testOverride;
        }
        OidcDiscovery current = cachedDiscovery;
        if (current != null && Duration.between(discoveryFetchedAt, Instant.now()).compareTo(DISCOVERY_TTL) < 0) {
            return current;
        }
        discoveryLock.lock();
        try {
            if (cachedDiscovery != null && Duration.between(discoveryFetchedAt, Instant.now()).compareTo(DISCOVERY_TTL) < 0) {
                return cachedDiscovery;
            }
            String issuer = stripTrailingSlash(requireIssuer());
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
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException("Interrupted loading OIDC discovery from " + url, e);
            } catch (Exception e) {
                throw new IllegalStateException("Failed loading OIDC discovery from " + url + ": " + e.getMessage(), e);
            }
        } finally {
            discoveryLock.unlock();
        }
    }

    private String effectiveIssuer() {
        if (testIssuerOverride != null && !RuntimeMode.current().isProduction()) {
            return nonBlankOrNull(testIssuerOverride);
        }
        return config != null ? config.oidcIssuer().map(KeycloakOidcClient::nonBlankOrNull).orElse(null) : null;
    }

    private String effectiveClientId() {
        if (testClientIdOverride != null && !RuntimeMode.current().isProduction()) {
            return nonBlankOrNull(testClientIdOverride);
        }
        return config != null ? config.oidcClientId().map(KeycloakOidcClient::nonBlankOrNull).orElse(null) : null;
    }

    private String requireIssuer() {
        String issuer = effectiveIssuer();
        if (issuer == null) {
            throw new IllegalStateException("wopi.oidc-issuer is not configured");
        }
        return issuer;
    }

    private String requireClientId() {
        String clientId = effectiveClientId();
        if (clientId == null) {
            throw new IllegalStateException("wopi.oidc-client-id is not configured");
        }
        return clientId;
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
        String clientId = effectiveClientId();
        if (resourceAccess != null && clientId != null) {
            JsonObject clientAccess = resourceAccess.getJsonObject(clientId);
            if (clientAccess != null) {
                addStrings(clientAccess.getJsonArray("roles"), out);
            }
        }
        addStrings(claims.getJsonArray("roles"), out);
    }

    private static String nonBlankOrNull(String value) {
        return (value == null || value.isBlank()) ? null : value.trim();
    }

    public static String generateRandomToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String sha256Base64Url(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String sha256Hex(String input) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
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
