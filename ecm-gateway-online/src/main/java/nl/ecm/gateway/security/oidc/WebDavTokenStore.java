package nl.ecm.gateway.security.oidc;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.vertx.core.json.JsonArray;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Multi-pod Phantom Token store issuing short, revocable, WebDAV-scoped opaque tokens
 * ({@code ecm_dav_<43 base64url chars>}, 256-bit CSPRNG entropy, 51 characters total).
 *
 * <p>Solves Windows 11 WebDAV Mini-Redirector / {@code net use} password length limits (127–256 chars,
 * which silently truncate ~1200-char Keycloak JWTs) while strengthening security:
 * <ul>
 *   <li>Only the SHA-256 hash is persisted — raw tokens are never stored in RAM or PostgreSQL.</li>
 *   <li>Tokens are strictly bound to their owner {@code userId} and scoped to WebDAV only.</li>
 *   <li>Tokens are immediately revocable on OIDC logout or via {@code DELETE /api/v1/auth/webdav-token}.</li>
 *   <li>Internally resolves to the user's {@link GatewayPrincipal} (including the verified Keycloak
 *       {@code access_token} for FileNet CPE OIDC propagation) without exposing the raw JWT to clients.</li>
 *   <li>Automatically uses PostgreSQL ({@code ecm_webdav_tokens}) in multi-pod OpenShift deployments
 *       and a bounded Caffeine cache in zero-DB dev/test modes.</li>
 * </ul>
 */
@ApplicationScoped
public class WebDavTokenStore {

    public static final String TOKEN_PREFIX = "ecm_dav_";
    private static final Logger LOG = LoggerFactory.getLogger(WebDavTokenStore.class);
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final int TOKEN_RANDOM_BYTES = 32; // 256 bits -> 43 base64url chars -> 51 chars total
    private static final int MAX_LOCAL_TOKENS = 4096;

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    PostgresDataSourceProvider postgresProvider;

    private final Cache<String, StoredToken> localTokens = Caffeine.newBuilder()
            .maximumSize(MAX_LOCAL_TOKENS)
            .expireAfterWrite(Duration.ofHours(24))
            .build();

    public record IssuedWebDavToken(String rawToken, String userId, Instant expiresAt) {
    }

    public record ResolvedWebDavToken(GatewayPrincipal principal, String sessionId) {
    }

    private record StoredToken(
            String tokenHash,
            String sessionId,
            GatewayPrincipal principal,
            Instant expiresAt,
            Instant createdAt
    ) {
    }

    public static boolean looksLikeWebDavToken(String candidate) {
        if (candidate == null) {
            return false;
        }
        String trimmed = candidate.trim();
        return trimmed.startsWith(TOKEN_PREFIX) && trimmed.length() >= 40 && trimmed.length() <= 96;
    }

    public boolean isClusterPostgresBacked() {
        String configured = gatewayConfig != null && gatewayConfig.cluster() != null
                && gatewayConfig.cluster().sessionBackend() != null
                ? gatewayConfig.cluster().sessionBackend().trim().toLowerCase(Locale.ROOT)
                : "auto";
        if ("postgresql".equals(configured) || "postgres".equals(configured)) {
            return true;
        }
        if ("memory".equals(configured)) {
            return false;
        }
        return postgresProvider != null && postgresProvider.isPostgresStateActive();
    }

    public IssuedWebDavToken issue(GatewayPrincipal principal, String sessionId, Instant maxExpiry) {
        if (principal == null || principal.userId() == null || principal.userId().isBlank()) {
            throw new IllegalArgumentException("Authenticated principal is required to issue a WebDAV token");
        }
        int ttlMinutes = gatewayConfig != null && gatewayConfig.webdav() != null
                && gatewayConfig.webdav().tokenTtlMinutes() > 0
                ? gatewayConfig.webdav().tokenTtlMinutes()
                : 480;

        Instant now = Instant.now();
        Instant defaultExpiry = now.plus(Duration.ofMinutes(ttlMinutes));
        Instant expiresAt = (maxExpiry != null && maxExpiry.isBefore(defaultExpiry))
                ? maxExpiry
                : defaultExpiry;
        if (!expiresAt.isAfter(now)) {
            expiresAt = now.plusSeconds(60L);
        }

        byte[] random = new byte[TOKEN_RANDOM_BYTES];
        SECURE_RANDOM.nextBytes(random);
        String rawToken = TOKEN_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        String tokenHash = sha256Hex(rawToken);
        String safeSessionId = (sessionId == null || sessionId.isBlank()) ? null : sessionId.trim();

        if (isClusterPostgresBacked()) {
            persistToPostgres(tokenHash, safeSessionId, principal, expiresAt);
        } else {
            localTokens.put(tokenHash, new StoredToken(tokenHash, safeSessionId, principal, expiresAt, now));
        }

        LOG.info("Issued short opaque WebDAV token for user='{}' (sessionBound={}, expiresAt={})",
                principal.userId(), safeSessionId != null, expiresAt);
        return new IssuedWebDavToken(rawToken, principal.userId(), expiresAt);
    }

    /**
     * Resolves an opaque {@code ecm_dav_...} token back to its {@link GatewayPrincipal}.
     * When {@code expectedUserId} is supplied (e.g. from HTTP Basic Auth), strictly verifies that
     * the username matches the token owner.
     */
    public Optional<GatewayPrincipal> resolve(String expectedUserId, String rawToken) {
        return resolveWithSession(expectedUserId, rawToken).map(ResolvedWebDavToken::principal);
    }

    /**
     * Resolves an opaque {@code ecm_dav_...} token back to its {@link GatewayPrincipal} and
     * optional backing OIDC {@code sessionId} (allowing callers to re-hydrate silently refreshed
     * OIDC access tokens for long-running WebDAV mounts).
     */
    public Optional<ResolvedWebDavToken> resolveWithSession(String expectedUserId, String rawToken) {
        if (!looksLikeWebDavToken(rawToken)) {
            return Optional.empty();
        }
        String tokenHash = sha256Hex(rawToken.trim());
        Optional<StoredToken> found = isClusterPostgresBacked()
                ? findInPostgres(tokenHash)
                : findLocal(tokenHash);
        if (found.isEmpty()) {
            return Optional.empty();
        }
        StoredToken record = found.get();
        if (record.expiresAt().isBefore(Instant.now())) {
            revokeByHash(tokenHash);
            return Optional.empty();
        }
        if (expectedUserId != null && !expectedUserId.isBlank()
                && !record.principal().userId().equalsIgnoreCase(expectedUserId.trim())) {
            LOG.warn("Rejected WebDAV opaque token: Basic username '{}' does not match token owner '{}'",
                    expectedUserId, record.principal().userId());
            return Optional.empty();
        }
        return Optional.of(new ResolvedWebDavToken(record.principal(), record.sessionId()));
    }

    public int revokeBySessionId(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return 0;
        }
        String sid = sessionId.trim();
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_webdav_tokens WHERE session_id = ?")) {
                ps.setString(1, sid);
                int removed = ps.executeUpdate();
                if (removed > 0) {
                    LOG.info("Revoked {} WebDAV opaque token(s) on OIDC session logout", removed);
                }
                return removed;
            } catch (SQLException e) {
                LOG.warn("Failed revoking WebDAV tokens for session in PostgreSQL: {}", e.getMessage());
                return 0;
            }
        }
        int removed = 0;
        for (Map.Entry<String, StoredToken> entry : localTokens.asMap().entrySet()) {
            if (sid.equals(entry.getValue().sessionId())) {
                if (localTokens.asMap().remove(entry.getKey()) != null) {
                    removed++;
                }
            }
        }
        if (removed > 0) {
            LOG.info("Revoked {} WebDAV opaque token(s) on OIDC session logout", removed);
        }
        return removed;
    }

    public int revokeByUserId(String userId) {
        if (userId == null || userId.isBlank()) {
            return 0;
        }
        String uid = userId.trim();
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "DELETE FROM ecm_webdav_tokens WHERE LOWER(user_id) = LOWER(?)")) {
                ps.setString(1, uid);
                int removed = ps.executeUpdate();
                if (removed > 0) {
                    LOG.info("Revoked {} WebDAV opaque token(s) for user='{}'", removed, uid);
                }
                return removed;
            } catch (SQLException e) {
                throw new IllegalStateException("Failed revoking WebDAV tokens in PostgreSQL", e);
            }
        }
        int removed = 0;
        for (Map.Entry<String, StoredToken> entry : localTokens.asMap().entrySet()) {
            if (uid.equalsIgnoreCase(entry.getValue().principal().userId())) {
                if (localTokens.asMap().remove(entry.getKey()) != null) {
                    removed++;
                }
            }
        }
        if (removed > 0) {
            LOG.info("Revoked {} WebDAV opaque token(s) for user='{}'", removed, uid);
        }
        return removed;
    }

    public void clear() {
        localTokens.invalidateAll();
    }

    private Optional<StoredToken> findLocal(String tokenHash) {
        StoredToken stored = localTokens.getIfPresent(tokenHash);
        if (stored == null) {
            return Optional.empty();
        }
        if (stored.expiresAt().isBefore(Instant.now())) {
            localTokens.invalidate(tokenHash);
            return Optional.empty();
        }
        return Optional.of(stored);
    }

    private void revokeByHash(String tokenHash) {
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_webdav_tokens WHERE token_hash = ?")) {
                ps.setString(1, tokenHash);
                ps.executeUpdate();
            } catch (SQLException ignored) {
            }
        } else {
            localTokens.invalidate(tokenHash);
        }
    }

    private void persistToPostgres(
            String tokenHash,
            String sessionId,
            GatewayPrincipal principal,
            Instant expiresAt
    ) {
        try (Connection conn = postgresProvider.getConnection()) {
            try (PreparedStatement purge = conn.prepareStatement(
                    "DELETE FROM ecm_webdav_tokens WHERE expires_at < NOW()")) {
                purge.executeUpdate();
            }
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO ecm_webdav_tokens
                        (token_hash, session_id, user_id, display_name, roles_json, groups_json, access_token, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                ps.setString(1, tokenHash);
                ps.setString(2, sessionId);
                ps.setString(3, principal.userId());
                ps.setString(4, principal.displayName());
                ps.setString(5, toJsonArray(principal.roles()).encode());
                ps.setString(6, toJsonArray(principal.groups()).encode());
                ps.setString(7, principal.bearerToken());
                ps.setTimestamp(8, Timestamp.from(expiresAt));
                ps.executeUpdate();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed persisting WebDAV opaque token in PostgreSQL", e);
        }
    }

    private Optional<StoredToken> findInPostgres(String tokenHash) {
        try (Connection conn = postgresProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement("""
                     SELECT token_hash, session_id, user_id, display_name, roles_json, groups_json,
                            access_token, expires_at, created_at
                     FROM ecm_webdav_tokens
                     WHERE token_hash = ? AND expires_at > NOW()
                     """)) {
            ps.setString(1, tokenHash);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                String userId = rs.getString(3);
                String displayName = rs.getString(4);
                Set<String> roles = fromJsonArray(rs.getString(5));
                Set<String> groups = fromJsonArray(rs.getString(6));
                String accessToken = rs.getString(7);
                Instant expiresAt = rs.getTimestamp(8).toInstant();
                Instant createdAt = rs.getTimestamp(9).toInstant();
                GatewayPrincipal principal = new GatewayPrincipal(
                        userId, displayName, roles, groups,
                        GatewayPrincipal.AuthType.KEYCLOAK_OIDC, null, accessToken
                );
                return Optional.of(new StoredToken(
                        rs.getString(1), rs.getString(2), principal, expiresAt, createdAt
                ));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed reading WebDAV opaque token from PostgreSQL", e);
        }
    }

    private static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static JsonArray toJsonArray(Set<String> values) {
        JsonArray arr = new JsonArray();
        if (values != null) {
            values.forEach(arr::add);
        }
        return arr;
    }

    private static Set<String> fromJsonArray(String raw) {
        Set<String> out = new HashSet<>();
        if (raw != null && !raw.isBlank()) {
            JsonArray arr = new JsonArray(raw);
            for (int i = 0; i < arr.size(); i++) {
                String v = arr.getString(i);
                if (v != null) {
                    out.add(v);
                }
            }
        }
        return Set.copyOf(out);
    }
}
