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
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Cryptographic RS256/RS384/RS512 JWT verifier backed by remote OIDC JWKS public keys.
 *
 * <p>Never accepts unsigned ({@code alg=none}) tokens; supports programmatic key registration for
 * offline unit tests with real generated RSA keypairs.
 */
@ApplicationScoped
public class JwksJwtVerifier {

    private static final Logger LOG = LoggerFactory.getLogger(JwksJwtVerifier.class);

    private final Map<String, PublicKey> keysByKid = new ConcurrentHashMap<>();

    public void registerStaticPublicKey(String kid, PublicKey publicKey) {
        keysByKid.put(kid, publicKey);
    }

    public void clearKeys() {
        keysByKid.clear();
    }

    public Optional<JsonObject> verify(
            String jwt,
            String expectedIssuer,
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

            long exp = claims.getLong("exp", 0L);
            if (exp > 0 && exp * 1000L <= System.currentTimeMillis()) {
                LOG.warn("Rejected expired JWT");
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

            return Optional.of(claims);
        } catch (Exception e) {
            LOG.warn("JWT verification error: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private PublicKey resolveKey(String kid, Supplier<String> jwksUriSupplier, HttpClient httpClient) {
        if (kid != null && keysByKid.containsKey(kid)) {
            return keysByKid.get(kid);
        }
        if (jwksUriSupplier != null && httpClient != null) {
            String uri = jwksUriSupplier.get();
            if (uri != null && !uri.isBlank()) {
                refreshJwks(uri, httpClient);
            }
        }
        if (kid != null && keysByKid.containsKey(kid)) {
            return keysByKid.get(kid);
        }
        return keysByKid.size() == 1 ? keysByKid.values().iterator().next() : null;
    }

    private synchronized void refreshJwks(String jwksUri, HttpClient httpClient) {
        try {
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
                int loaded = 0;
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
                    keysByKid.put(kid, kf.generatePublic(new RSAPublicKeySpec(mod, exp)));
                    loaded++;
                }
                LOG.info("Loaded {} RSA public key(s) from JWKS ({})", loaded, jwksUri);
            }
        } catch (Exception e) {
            LOG.warn("Could not refresh JWKS from {}: {}", jwksUri, e.getMessage());
        }
    }

    private static String stripTrailingSlash(String s) {
        return s != null && s.endsWith("/") ? s.substring(0, s.length() - 1) : s;
    }
}
