package nl.ecm.gateway.security.oidc;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;

/**
 * Bounded, expiry-pruned server-side OIDC browser session and PKCE/nonce/CSRF state store.
 *
 * <p>Uses bounded Caffeine caches locally (preventing unbounded heap growth or state-wipe DoS) and
 * automatically switches to PostgreSQL ({@code ecm_oidc_sessions} / {@code ecm_oidc_states}) using
 * database {@code NOW()} timestamps when running multi-pod in OpenShift.
 */
@ApplicationScoped
public class OidcSessionStore {

    private static final Duration STATE_TTL = Duration.ofMinutes(10);
    private static final int MAX_LOCAL_SESSIONS = 4096;
    private static final int MAX_LOCAL_STATES = 4096;

    @Inject
    WopiConfig config;

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    PostgresDataSourceProvider postgresProvider;

    private final Cache<String, OidcSession> sessions = Caffeine.newBuilder()
            .maximumSize(MAX_LOCAL_SESSIONS)
            .expireAfterWrite(Duration.ofHours(12))
            .build();

    private final Cache<String, OidcStateEntry> pendingStates = Caffeine.newBuilder()
            .maximumSize(MAX_LOCAL_STATES)
            .expireAfterWrite(STATE_TTL)
            .build();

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

    public String createState() {
        return createState(null, null, null);
    }

    public String createState(String codeVerifier, String nonce, String bindingHash) {
        String state = UUID.randomUUID().toString();
        Instant expiresAt = Instant.now().plus(STATE_TTL);
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         INSERT INTO ecm_oidc_states (state_token, expires_at, code_verifier, nonce, binding_hash)
                         VALUES (?, NOW() + (? * INTERVAL '1 second'), ?, ?, ?)
                         """)) {
                ps.setString(1, state);
                ps.setLong(2, STATE_TTL.toSeconds());
                ps.setString(3, codeVerifier);
                ps.setString(4, nonce);
                ps.setString(5, bindingHash);
                ps.executeUpdate();
                return state;
            } catch (SQLException e) {
                throw new IllegalStateException("Failed persisting OIDC CSRF/PKCE state in PostgreSQL", e);
            }
        }
        pendingStates.put(state, new OidcStateEntry(state, codeVerifier, nonce, bindingHash, expiresAt));
        return state;
    }

    public boolean consumeState(String state) {
        return consumeStateEntry(state).isPresent();
    }

    public Optional<OidcStateEntry> consumeStateEntry(String state) {
        if (state == null || state.isBlank()) {
            return Optional.empty();
        }
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         DELETE FROM ecm_oidc_states
                         WHERE state_token = ? AND expires_at >= NOW()
                         RETURNING state_token, code_verifier, nonce, binding_hash, expires_at
                         """)) {
                ps.setString(1, state);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return Optional.of(new OidcStateEntry(
                                rs.getString(1),
                                rs.getString(2),
                                rs.getString(3),
                                rs.getString(4),
                                rs.getTimestamp(5).toInstant()
                        ));
                    }
                    return Optional.empty();
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed consuming OIDC CSRF/PKCE state from PostgreSQL", e);
            }
        }
        OidcStateEntry entry = pendingStates.asMap().remove(state);
        if (entry == null || entry.expiresAt().isBefore(Instant.now())) {
            return Optional.empty();
        }
        return Optional.of(entry);
    }

    public OidcSession putSession(
            GatewayPrincipal principal,
            String accessToken,
            String idToken,
            Instant expiresAt,
            JsonObject rawClaims
    ) {
        return putSession(principal, accessToken, idToken, null, expiresAt, expiresAt, rawClaims);
    }

    public OidcSession putSession(
            GatewayPrincipal principal,
            String accessToken,
            String idToken,
            String refreshToken,
            Instant accessTokenExpiresAt,
            Instant sessionExpiresAt,
            JsonObject rawClaims
    ) {
        String sessionId = UUID.randomUUID().toString();
        JsonObject safeClaims = rawClaims == null ? new JsonObject() : rawClaims;
        Instant safeAccessExp = accessTokenExpiresAt != null ? accessTokenExpiresAt : sessionExpiresAt;
        Instant safeSessionExp = (sessionExpiresAt != null && !sessionExpiresAt.isBefore(safeAccessExp))
                ? sessionExpiresAt
                : safeAccessExp;
        OidcSession session = new OidcSession(
                sessionId, principal, accessToken, idToken, refreshToken, safeAccessExp, safeSessionExp, safeClaims
        );
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         INSERT INTO ecm_oidc_sessions
                         (session_id, user_id, display_name, auth_type, roles_json, groups_json,
                          access_token, id_token, refresh_token, access_token_expires_at, expires_at, raw_claims_json)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                         """)) {
                ps.setString(1, sessionId);
                ps.setString(2, principal.userId());
                ps.setString(3, principal.displayName());
                ps.setString(4, principal.authType().name());
                ps.setString(5, toJsonArray(principal.roles()).encode());
                ps.setString(6, toJsonArray(principal.groups()).encode());
                ps.setString(7, accessToken);
                ps.setString(8, idToken);
                ps.setString(9, refreshToken);
                ps.setTimestamp(10, Timestamp.from(safeAccessExp));
                ps.setTimestamp(11, Timestamp.from(safeSessionExp));
                ps.setString(12, safeClaims.encode());
                ps.executeUpdate();
                return session;
            } catch (SQLException e) {
                throw new IllegalStateException("Failed persisting OIDC session in PostgreSQL", e);
            }
        }
        sessions.put(sessionId, session);
        return session;
    }

    public OidcSession updateSession(
            String sessionId,
            GatewayPrincipal principal,
            String accessToken,
            String idToken,
            String refreshToken,
            Instant accessTokenExpiresAt,
            Instant sessionExpiresAt,
            JsonObject rawClaims
    ) {
        JsonObject safeClaims = rawClaims == null ? new JsonObject() : rawClaims;
        Instant safeAccessExp = accessTokenExpiresAt != null ? accessTokenExpiresAt : sessionExpiresAt;
        Instant safeSessionExp = (sessionExpiresAt != null && !sessionExpiresAt.isBefore(safeAccessExp))
                ? sessionExpiresAt
                : safeAccessExp;
        OidcSession updated = new OidcSession(
                sessionId, principal, accessToken, idToken, refreshToken, safeAccessExp, safeSessionExp, safeClaims
        );
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         UPDATE ecm_oidc_sessions
                         SET user_id = ?, display_name = ?, auth_type = ?, roles_json = ?, groups_json = ?,
                             access_token = ?, id_token = ?, refresh_token = ?,
                             access_token_expires_at = ?, expires_at = ?, raw_claims_json = ?
                         WHERE session_id = ?
                         """)) {
                ps.setString(1, principal.userId());
                ps.setString(2, principal.displayName());
                ps.setString(3, principal.authType().name());
                ps.setString(4, toJsonArray(principal.roles()).encode());
                ps.setString(5, toJsonArray(principal.groups()).encode());
                ps.setString(6, accessToken);
                ps.setString(7, idToken);
                ps.setString(8, refreshToken);
                ps.setTimestamp(9, Timestamp.from(safeAccessExp));
                ps.setTimestamp(10, Timestamp.from(safeSessionExp));
                ps.setString(11, safeClaims.encode());
                ps.setString(12, sessionId);
                ps.executeUpdate();
                return updated;
            } catch (SQLException e) {
                throw new IllegalStateException("Failed updating OIDC session in PostgreSQL", e);
            }
        }
        sessions.put(sessionId, updated);
        return updated;
    }

    public Optional<OidcSession> find(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return Optional.empty();
        }
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         SELECT session_id, user_id, display_name, auth_type, roles_json, groups_json,
                                access_token, id_token, refresh_token,
                                COALESCE(access_token_expires_at, expires_at), expires_at, raw_claims_json
                         FROM ecm_oidc_sessions
                         WHERE session_id = ? AND expires_at > NOW()
                         """)) {
                ps.setString(1, sessionId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        return Optional.empty();
                    }
                    return Optional.of(mapSession(rs));
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed loading OIDC session from PostgreSQL", e);
            }
        }
        OidcSession session = sessions.getIfPresent(sessionId);
        if (session == null) {
            return Optional.empty();
        }
        if (session.expiresAt().isBefore(Instant.now())) {
            sessions.invalidate(sessionId);
            return Optional.empty();
        }
        return Optional.of(session);
    }

    public OidcSession remove(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         DELETE FROM ecm_oidc_sessions
                         WHERE session_id = ?
                         RETURNING session_id, user_id, display_name, auth_type, roles_json, groups_json,
                                   access_token, id_token, refresh_token,
                                   COALESCE(access_token_expires_at, expires_at), expires_at, raw_claims_json
                         """)) {
                ps.setString(1, sessionId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        return mapSession(rs);
                    }
                    return null;
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed deleting OIDC session from PostgreSQL", e);
            }
        }
        return sessions.asMap().remove(sessionId);
    }

    public void clear() {
        sessions.invalidateAll();
        pendingStates.invalidateAll();
    }

    private static OidcSession mapSession(ResultSet rs) throws SQLException {
        String sessionId = rs.getString(1);
        String userId = rs.getString(2);
        String displayName = rs.getString(3);
        GatewayPrincipal.AuthType authType = GatewayPrincipal.AuthType.valueOf(rs.getString(4));
        Set<String> roles = fromJsonArray(rs.getString(5));
        Set<String> groups = fromJsonArray(rs.getString(6));
        String accessToken = rs.getString(7);
        String idToken = rs.getString(8);
        String refreshToken = rs.getString(9);
        Instant accessTokenExpiresAt = rs.getTimestamp(10).toInstant();
        Instant expiresAt = rs.getTimestamp(11).toInstant();
        JsonObject rawClaims = new JsonObject(rs.getString(12));
        GatewayPrincipal principal = new GatewayPrincipal(
                userId, displayName, roles, groups, authType, null, accessToken
        );
        return new OidcSession(
                sessionId, principal, accessToken, idToken, refreshToken,
                accessTokenExpiresAt, expiresAt, rawClaims
        );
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

    public record OidcStateEntry(
            String stateToken,
            String codeVerifier,
            String nonce,
            String bindingHash,
            Instant expiresAt
    ) {
    }

    public record OidcSession(
            String sessionId,
            GatewayPrincipal principal,
            String accessToken,
            String idToken,
            String refreshToken,
            Instant accessTokenExpiresAt,
            Instant expiresAt,
            JsonObject rawClaims
    ) {
        public boolean isAccessTokenExpiringSoon(Instant now, Duration skew) {
            if (accessTokenExpiresAt == null) {
                return false;
            }
            return !accessTokenExpiresAt.isAfter(now.plus(skew));
        }
    }
}
