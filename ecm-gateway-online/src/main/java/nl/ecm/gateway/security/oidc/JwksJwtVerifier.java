package nl.ecm.gateway.security.oidc;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Cryptographic RS256/RS384/RS512 JWT verifier backed by remote OIDC JWKS public keys.
 *
 * <p>Enforces fail-closed validation: rejects {@code alg=none}, requires a valid {@code exp} claim,
 * verifies {@code nbf} (with small clock skew), optionally enforces {@code aud}/{@code azp} and
 * {@code iss}, throttles remote JWKS refreshes with a {@link ReentrantLock} (zero virtual-thread
 * pinning), and atomically swaps key snapshots so rotated/revoked keys are evicted.
 */
@ApplicationScoped
public class JwksJwtVerifier {

    private static final Logger LOG = LoggerFactory.getLogger(JwksJwtVerifier.class);
    private static final long CLOCK_SKEW_SECONDS = 30L;
    private static final long MIN_JWKS_REFRESH_INTERVAL_MS = 30_000L;

    private final ReentrantLock refreshLock = new ReentrantLock();
    private volatile Map<String, PublicKey> keysByKid = Map.of();
    private volatile long lastRefreshAttemptMs;

    public void registerStaticPublicKey(String kid, PublicKey publicKey) {
        refreshLock.lock();
        try {
            Map<String, PublicKey> updated = new HashMap<>(keysByKid);
            updated.put(kid, publicKey);
            keysByKid = Collections.unmodifiableMap(updated);
        } finally {
            refreshLock.unlock();
        }
    }

    public void clearKeys() {
        refreshLock.lock();
        try {
            keysByKid = Map.of();
            lastRefreshAttemptMs = 0L;
        } finally {
            refreshLock.unlock();
        }
    }

    public Optional<JsonObject> verify(
            String jwt,
            String expectedIssuer,
            Supplier<String> jwksUriSupplier,
            HttpClient httpClient
    ) {
        return verify(jwt, expectedIssuer, null, jwksUriSupplier, httpClient);
    }

    public Optional<JsonObject> verify(
            String jwt,
            String expectedIssuer,
            String expectedAudience,
            Supplier<String> jwksUriSupplier,
            HttpClient httpClient
    ) {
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

            String alg = header.getString("alg", "");
            String jcaAlg = switch (alg) {
                case "RS256" -> "SHA256withRSA";
                case "RS384" -> "SHA384withRSA";
                case "RS512" -> "SHA512withRSA";
                default -> null;
            };
            if (jcaAlg == null) {
                LOG.warn("Rejected JWT with unsupported alg='{}'", alg);
                return Optional.empty();
            }

            String kid = header.getString("kid");
            PublicKey key = resolveKey(kid, jwksUriSupplier, httpClient);
            if (key == null) {
                LOG.warn("No matching JWKS RSA public key found for kid={}", kid);
                return Optional.empty();
            }

            Signature verifier = Signature.getInstance(jcaAlg);
            verifier.initVerify(key);
            verifier.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            if (!verifier.verify(signatureBytes)) {
                LOG.warn("JWT RSA signature verification failed");
                return Optional.empty();
            }

            long nowSec = System.currentTimeMillis() / 1000L;
            Long exp = claims.getLong("exp");
            if (exp == null || exp <= 0L || (exp + CLOCK_SKEW_SECONDS) <= nowSec) {
                LOG.warn("Rejected JWT with missing or expired exp claim");
                return Optional.empty();
            }

            Long nbf = claims.getLong("nbf");
            if (nbf != null && (nbf - CLOCK_SKEW_SECONDS) > nowSec) {
                LOG.warn("Rejected JWT not yet valid (nbf={})", nbf);
                return Optional.empty();
            }

            if (expectedIssuer != null && !expectedIssuer.isBlank()) {
                String normExpected = stripTrailingSlash(expectedIssuer.trim());
                String normActual = stripTrailingSlash(claims.getString("iss", ""));
                if (!normExpected.equals(normActual)) {
                    LOG.warn("JWT issuer mismatch: expected={} actual={}", normExpected, normActual);
                    return Optional.empty();
                }
            }

            if (expectedAudience != null && !expectedAudience.isBlank()) {
                if (!matchesAudienceOrAzp(claims, expectedAudience.trim())) {
                    LOG.warn("JWT audience/azp mismatch: expected={}", expectedAudience);
                    return Optional.empty();
                }
            }

            return Optional.of(claims);
        } catch (Exception e) {
            LOG.warn("JWT verification error: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private static boolean matchesAudienceOrAzp(JsonObject claims, String expected) {
        String azp = claims.getString("azp");
        if (expected.equals(azp)) {
            return true;
        }
        Object audObj = claims.getValue("aud");
        if (audObj instanceof String s) {
            return expected.equals(s);
        }
        if (audObj instanceof JsonArray arr) {
            for (int i = 0; i < arr.size(); i++) {
                if (expected.equals(arr.getString(i))) {
                    return true;
                }
            }
        }
        return false;
    }

    private PublicKey resolveKey(String kid, Supplier<String> jwksUriSupplier, HttpClient httpClient) {
        Map<String, PublicKey> snapshot = keysByKid;
        if (kid != null && !kid.isBlank()) {
            PublicKey existing = snapshot.get(kid);
            if (existing != null) {
                return existing;
            }
        } else if (snapshot.size() == 1) {
            return snapshot.values().iterator().next();
        }

        if (jwksUriSupplier != null && httpClient != null) {
            String uri = jwksUriSupplier.get();
            if (uri != null && !uri.isBlank()) {
                refreshJwksThrottled(uri, httpClient);
            }
        }
        snapshot = keysByKid;
        if (kid != null && !kid.isBlank()) {
            return snapshot.get(kid);
        }
        return snapshot.size() == 1 ? snapshot.values().iterator().next() : null;
    }

    private void refreshJwksThrottled(String jwksUri, HttpClient httpClient) {
        long now = System.currentTimeMillis();
        if (now - lastRefreshAttemptMs < MIN_JWKS_REFRESH_INTERVAL_MS) {
            return;
        }
        refreshLock.lock();
        try {
            now = System.currentTimeMillis();
            if (now - lastRefreshAttemptMs < MIN_JWKS_REFRESH_INTERVAL_MS) {
                return;
            }
            lastRefreshAttemptMs = now;
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(jwksUri))
                    .timeout(Duration.ofSeconds(8))
                    .GET()
                    .build();
            HttpResponse<String> res = httpClient.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (res.statusCode() != 200) {
                throw new IllegalStateException("JWKS endpoint returned HTTP " + res.statusCode());
            }
            JsonObject jwks = new JsonObject(res.body());
            JsonArray keys = jwks.getJsonArray("keys");
            if (keys != null) {
                KeyFactory kf = KeyFactory.getInstance("RSA");
                Map<String, PublicKey> fresh = new HashMap<>();
                for (int i = 0; i < keys.size(); i++) {
                    JsonObject k = keys.getJsonObject(i);
                    if (!"RSA".equals(k.getString("kty"))) {
                        continue;
                    }
                    String use = k.getString("use");
                    if (use != null && !use.isBlank() && !"sig".equalsIgnoreCase(use)) {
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
                    fresh.put(kid, kf.generatePublic(new RSAPublicKeySpec(mod, exp)));
                }
                if (!fresh.isEmpty()) {
                    keysByKid = Collections.unmodifiableMap(fresh);
                    LOG.info("Loaded {} RSA signing key(s) from JWKS ({})", fresh.size(), jwksUri);
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.warn("Interrupted while refreshing JWKS from {}: {}", jwksUri, e.getMessage());
        } catch (Exception e) {
            LOG.warn("Could not refresh JWKS from {}: {}", jwksUri, e.getMessage());
        } finally {
            refreshLock.unlock();
        }
    }

    private static String stripTrailingSlash(String s) {
        return s != null && s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }
}
