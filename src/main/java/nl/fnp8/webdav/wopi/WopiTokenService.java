package nl.fnp8.webdav.wopi;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.spi.DavPath;

/**
 * Issues and verifies short-lived HMAC-SHA256 signed WOPI {@code access_token} tokens.
 *
 * <p>Each token is scoped to a single {@code (userId, fileId, canWrite, expiry)} tuple so Collabora Online
 * callbacks never need Keycloak JWTs or FileNet credentials.
 */
@ApplicationScoped
public class WopiTokenService {

    private static final String HMAC_ALG = "HmacSHA256";

    @Inject
    WopiConfig config;

    public IssuedToken issue(WopiPrincipal principal, DavPath documentPath) {
        long expiresAtEpochMillis = Instant.now().plusSeconds(config.tokenTtlSeconds()).toEpochMilli();
        String fileId = WopiFileIdCodec.encode(documentPath);

        JsonObject payload = new JsonObject()
                .put("sub", principal.userId())
                .put("name", principal.displayName())
                .put("fid", fileId)
                .put("w", principal.canWrite())
                .put("src", principal.authSource())
                .put("roles", new JsonArray(principal.roles().stream().toList()))
                .put("groups", new JsonArray(principal.groups().stream().toList()))
                .put("exp", expiresAtEpochMillis);

        String payloadB64 = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(payload.encode().getBytes(StandardCharsets.UTF_8));
        String signatureB64 = sign(payloadB64);
        return new IssuedToken(payloadB64 + "." + signatureB64, expiresAtEpochMillis, fileId);
    }

    public Optional<VerifiedToken> verify(String token, String expectedFileId) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        int dot = token.indexOf('.');
        if (dot <= 0 || dot == token.length() - 1) {
            return Optional.empty();
        }
        String payloadB64 = token.substring(0, dot);
        String providedSig = token.substring(dot + 1);
        String expectedSig = sign(payloadB64);
        if (!MessageDigest.isEqual(
                providedSig.getBytes(StandardCharsets.UTF_8),
                expectedSig.getBytes(StandardCharsets.UTF_8)
        )) {
            return Optional.empty();
        }

        try {
            String json = new String(Base64.getUrlDecoder().decode(payloadB64), StandardCharsets.UTF_8);
            JsonObject obj = new JsonObject(json);
            long exp = obj.getLong("exp", 0L);
            if (exp <= System.currentTimeMillis()) {
                return Optional.empty();
            }
            String fid = obj.getString("fid");
            if (expectedFileId != null && !expectedFileId.equals(fid)) {
                return Optional.empty();
            }

            Set<String> roles = readStringSet(obj.getJsonArray("roles"));
            Set<String> groups = readStringSet(obj.getJsonArray("groups"));
            WopiPrincipal principal = new WopiPrincipal(
                    obj.getString("sub", "unknown"),
                    obj.getString("name", obj.getString("sub", "unknown")),
                    roles,
                    groups,
                    Boolean.TRUE.equals(obj.getBoolean("w", false)),
                    obj.getString("src", "wopi-token")
            );
            return Optional.of(new VerifiedToken(principal, fid, exp));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private String sign(String payloadB64) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(config.tokenSecret().getBytes(StandardCharsets.UTF_8), HMAC_ALG));
            byte[] sig = mac.doFinal(payloadB64.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(sig);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign WOPI access token", e);
        }
    }

    private static Set<String> readStringSet(JsonArray arr) {
        Set<String> set = new LinkedHashSet<>();
        if (arr != null) {
            for (int i = 0; i < arr.size(); i++) {
                String v = arr.getString(i);
                if (v != null && !v.isBlank()) {
                    set.add(v);
                }
            }
        }
        return set;
    }

    public record IssuedToken(String accessToken, long accessTokenTtlMillis, String fileId) {
    }

    public record VerifiedToken(WopiPrincipal principal, String fileId, long expiresAtEpochMillis) {
    }
}
