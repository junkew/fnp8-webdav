package nl.ecm.gateway.protocol.wopi;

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
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;

/**
 * Issues and verifies short-lived HMAC-SHA256 signed WOPI {@code access_token} values scoped
 * to {@code (principal, fileId, canWrite, expiry, optional oidcSessionId)}.
 *
 * <p>When bound to an {@link OidcSessionStore} session ({@code sid} claim), verification
 * re-hydrates (and transparently refreshes via {@link KeycloakOidcClient}) the user's live OIDC
 * {@code bearerToken} for passwordless IBM FileNet P8 {@code OpenTokenCredentials} propagation
 * AND immediately revokes the WOPI token upon logout.
 */
@ApplicationScoped
public class WopiTokenService {

    private static final String HMAC_ALG = "HmacSHA256";

    private final WopiConfig config;
    private final OidcSessionStore oidcSessionStore;
    private final KeycloakOidcClient oidcClient;

    public WopiTokenService(WopiConfig config, OidcSessionStore oidcSessionStore) {
        this(config, oidcSessionStore, null);
    }

    @Inject
    public WopiTokenService(
            WopiConfig config,
            OidcSessionStore oidcSessionStore,
            KeycloakOidcClient oidcClient
    ) {
        this.config = config;
        this.oidcSessionStore = oidcSessionStore;
        this.oidcClient = oidcClient;
    }

    public IssuedToken issue(GatewayPrincipal principal, boolean canWrite, DavPath documentPath) {
        return issue(principal, canWrite, documentPath, null);
    }

    public IssuedToken issue(
            GatewayPrincipal principal,
            boolean canWrite,
            DavPath documentPath,
            String oidcSessionId
    ) {
        long expiresAtEpochMillis = Instant.now().plusSeconds(config.tokenTtlSeconds()).toEpochMilli();
        String fileId = WopiFileIdCodec.encode(documentPath);

        JsonObject payload = new JsonObject()
                .put("sub", principal.userId())
                .put("name", principal.displayName())
                .put("fid", fileId)
                .put("w", canWrite)
                .put("auth", principal.authType().name())
                .put("roles", new JsonArray(principal.roles().stream().toList()))
                .put("groups", new JsonArray(principal.groups().stream().toList()))
                .put("exp", expiresAtEpochMillis);
        if (oidcSessionId != null && !oidcSessionId.isBlank()) {
            payload.put("sid", oidcSessionId);
        }

        String payloadB64 = Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(payload.encode().getBytes(StandardCharsets.UTF_8));
        String signatureB64 = sign(payloadB64);
        return new IssuedToken(payloadB64 + "." + signatureB64, expiresAtEpochMillis, fileId);
    }

    public Optional<VerifiedToken> verify(String token, String expectedFileId) {
        if (token == null || token.isBlank() || expectedFileId == null || expectedFileId.isBlank()) {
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
            if (!expectedFileId.equals(fid)) {
                return Optional.empty();
            }

            GatewayPrincipal.AuthType authType = parseAuthType(obj.getString("auth"));
            if (authType == null) {
                return Optional.empty();
            }

            boolean canWrite = Boolean.TRUE.equals(obj.getBoolean("w", false));
            String sid = obj.getString("sid");
            if (sid != null && !sid.isBlank() && (oidcClient != null || oidcSessionStore != null)) {
                // Re-hydrate live OIDC session (transparently refreshing short-lived access_token + revoking on logout)
                Optional<OidcSessionStore.OidcSession> activeSession = oidcClient != null
                        ? oidcClient.findSession(sid)
                        : oidcSessionStore.find(sid);
                if (activeSession.isEmpty()) {
                    return Optional.empty();
                }
                return Optional.of(new VerifiedToken(activeSession.get().principal(), canWrite, fid, exp));
            }

            Set<String> roles = readStringSet(obj.getJsonArray("roles"));
            Set<String> groups = readStringSet(obj.getJsonArray("groups"));
            GatewayPrincipal principal = new GatewayPrincipal(
                    obj.getString("sub", "unknown"),
                    obj.getString("name", obj.getString("sub", "unknown")),
                    roles,
                    groups,
                    authType,
                    null,
                    null
            );
            return Optional.of(new VerifiedToken(principal, canWrite, fid, exp));
        } catch (Exception e) {
            return Optional.empty();
        }
    }

    private String sign(String payloadB64) {
        String secret = config.tokenSecret();
        if (secret == null || secret.isBlank()) {
            throw new IllegalStateException("wopi.token-secret must be configured");
        }
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), HMAC_ALG));
            byte[] sig = mac.doFinal(payloadB64.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(sig);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to sign WOPI access token", e);
        }
    }

    private static GatewayPrincipal.AuthType parseAuthType(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            return GatewayPrincipal.AuthType.valueOf(raw);
        } catch (IllegalArgumentException e) {
            return null;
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

    public record VerifiedToken(GatewayPrincipal principal, boolean canWrite, String fileId, long expiresAtMillis) {
    }
}
