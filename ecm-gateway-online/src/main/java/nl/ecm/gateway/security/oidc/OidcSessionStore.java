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
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;

/**
 * Bounded, expiry-pruned server-side OIDC browser session and CSRF state store.
 *
 * <p>Automatically switches between fast in-memory storage (single-pod / local dev / test) and
 * shared PostgreSQL persistence ({@code ecm_oidc_sessions} / {@code ecm_oidc_states}) when running
 * multi-pod in OpenShift so login callbacks and browser sessions work seamlessly across replicas
 * without requiring sticky sessions.
 */
@ApplicationScoped
public class OidcSessionStore {

    private static final Duration STATE_TTL = Duration.ofMinutes(10);

    @Inject
    WopiConfig config;

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    PostgresDataSourceProvider postgresProvider;

    private final Map<String, OidcSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, Instant> pendingStates = new ConcurrentHashMap<>();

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
        String state = UUID.randomUUID().toString();
        Instant expiresAt = Instant.now().plus(STATE_TTL);
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection()) {
                prunePostgresStates(conn);
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO ecm_oidc_states (state_token, expires_at) VALUES (?, ?)")) {
                    ps.setString(1, state);
                    ps.setTimestamp(2, Timestamp.from(expiresAt));
                    ps.executeUpdate();
                }
                return state;
            } catch (SQLException e) {
                throw new IllegalStateException("Failed persisting OIDC CSRF state in PostgreSQL", e);
            }
        }
        pruneStates();
        if (pendingStates.size() >= Math.max(100, config.maxOidcSessions())) {
            pendingStates.clear();
        }
        pendingStates.put(state, expiresAt);
        return state;
    }

    public boolean consumeState(String state) {
        if (state == null || state.isBlank()) {
            return false;
        }
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection()) {
                prunePostgresStates(conn);
                try (PreparedStatement ps = conn.prepareStatement(
                        "DELETE FROM ecm_oidc_states WHERE state_token = ? AND expires_at >= ?")) {
                    ps.setString(1, state);
                    ps.setTimestamp(2, Timestamp.from(Instant.now()));
                    return ps.executeUpdate() > 0;
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed consuming OIDC CSRF state from PostgreSQL", e);
            }
        }
        pruneStates();
        Instant expiry = pendingStates.remove(state);
        return expiry != null && !expiry.isBefore(Instant.now());
    }

    public OidcSession putSession(
            GatewayPrincipal principal,
            String accessToken,
            String idToken,
            Instant expiresAt,
            JsonObject rawClaims
    ) {
        String sessionId = UUID.randomUUID().toString();
        JsonObject safeClaims = rawClaims == null ? new JsonObject() : rawClaims;
        OidcSession session = new OidcSession(sessionId, principal, accessToken, idToken, expiresAt, safeClaims);
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection()) {
                prunePostgresSessions(conn);
                try (PreparedStatement ps = conn.prepareStatement("""
                        INSERT INTO ecm_oidc_sessions
                        (session_id, user_id, display_name, auth_type, roles_json, groups_json,
                         access_token, id_token, expires_at, raw_claims_json)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """)) {
                    ps.setString(1, sessionId);
                    ps.setString(2, principal.userId());
                    ps.setString(3, principal.displayName());
                    ps.setString(4, principal.authType().name());
                    ps.setString(5, toJsonArray(principal.roles()).encode());
                    ps.setString(6, toJsonArray(principal.groups()).encode());
                    ps.setString(7, accessToken);
                    ps.setString(8, idToken);
                    ps.setTimestamp(9, Timestamp.from(expiresAt));
                    ps.setString(10, safeClaims.encode());
                    ps.executeUpdate();
                }
                return session;
            } catch (SQLException e) {
                throw new IllegalStateException("Failed persisting OIDC session in PostgreSQL", e);
            }
        }
        pruneSessions();
        int max = Math.max(10, config.maxOidcSessions());
        if (sessions.size() >= max) {
            evictOldestSession();
        }
        sessions.put(sessionId, session);
        return session;
    }

    public Optional<OidcSession> find(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return Optional.empty();
        }
        if (isClusterPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         SELECT session_id, user_id, display_name, auth_type, roles_json, groups_json,
                                access_token, id_token, expires_at, raw_claims_json
                         FROM ecm_oidc_sessions
                         WHERE session_id = ?
                         """)) {
                ps.setString(1, sessionId);
                try (ResultSet rs = ps.executeQuery()) {
                    if (!rs.next()) {
                        return Optional.empty();
                    }
                    Instant exp = rs.getTimestamp(9).toInstant();
                    if (exp.isBefore(Instant.now())) {
                        deletePostgresSession(conn, sessionId);
                        return Optional.empty();
                    }
                    return Optional.of(mapSession(rs, exp));
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed loading OIDC session from PostgreSQL", e);
            }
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

    public OidcSession remove(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return null;
        }
        if (isClusterPostgresBacked()) {
            Optional<OidcSession> existing = find(sessionId);
            try (Connection conn = postgresProvider.getConnection()) {
                deletePostgresSession(conn, sessionId);
            } catch (SQLException e) {
                throw new IllegalStateException("Failed deleting OIDC session from PostgreSQL", e);
            }
            return existing.orElse(null);
        }
        return sessions.remove(sessionId);
    }

    public void clear() {
        sessions.clear();
        pendingStates.clear();
    }

    private static void deletePostgresSession(Connection conn, String sessionId) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_oidc_sessions WHERE session_id = ?")) {
            ps.setString(1, sessionId);
            ps.executeUpdate();
        }
    }

    private static void prunePostgresSessions(Connection conn) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_oidc_sessions WHERE expires_at < ?")) {
            ps.setTimestamp(1, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        }
    }

    private static void prunePostgresStates(Connection conn) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_oidc_states WHERE expires_at < ?")) {
            ps.setTimestamp(1, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        }
    }

    private static OidcSession mapSession(ResultSet rs, Instant expiresAt) throws SQLException {
        String sessionId = rs.getString(1);
        String userId = rs.getString(2);
        String displayName = rs.getString(3);
        GatewayPrincipal.AuthType authType = GatewayPrincipal.AuthType.valueOf(rs.getString(4));
        Set<String> roles = fromJsonArray(rs.getString(5));
        Set<String> groups = fromJsonArray(rs.getString(6));
        String accessToken = rs.getString(7);
        String idToken = rs.getString(8);
        JsonObject rawClaims = new JsonObject(rs.getString(10));
        GatewayPrincipal principal = new GatewayPrincipal(
                userId, displayName, roles, groups, authType, null, accessToken
        );
        return new OidcSession(sessionId, principal, accessToken, idToken, expiresAt, rawClaims);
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

    private void pruneSessions() {
        Instant now = Instant.now();
        sessions.entrySet().removeIf(e -> e.getValue().expiresAt().isBefore(now));
    }

    private void pruneStates() {
        Instant now = Instant.now();
        pendingStates.entrySet().removeIf(e -> e.getValue().isBefore(now));
    }

    private void evictOldestSession() {
        String oldestKey = null;
        Instant oldestExpiry = Instant.MAX;
        for (Map.Entry<String, OidcSession> e : sessions.entrySet()) {
            if (e.getValue().expiresAt().isBefore(oldestExpiry)) {
                oldestExpiry = e.getValue().expiresAt();
                oldestKey = e.getKey();
            }
        }
        if (oldestKey != null) {
            sessions.remove(oldestKey);
        }
    }

    public record OidcSession(
            String sessionId,
            GatewayPrincipal principal,
            String accessToken,
            String idToken,
            Instant expiresAt,
            JsonObject rawClaims
    ) {
    }
}
