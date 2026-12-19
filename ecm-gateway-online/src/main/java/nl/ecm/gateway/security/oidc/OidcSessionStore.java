package nl.ecm.gateway.security.oidc;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Bounded, expiry-pruned server-side OIDC browser session and CSRF state store.
 */
@ApplicationScoped
public class OidcSessionStore {

    private static final Duration STATE_TTL = Duration.ofMinutes(10);

    @Inject
    WopiConfig config;

    private final Map<String, OidcSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, Instant> pendingStates = new ConcurrentHashMap<>();

    public String createState() {
        pruneStates();
        if (pendingStates.size() >= Math.max(100, config.maxOidcSessions())) {
            pendingStates.clear();
        }
        String state = UUID.randomUUID().toString();
        pendingStates.put(state, Instant.now().plus(STATE_TTL));
        return state;
    }

    public boolean consumeState(String state) {
        pruneStates();
        if (state == null || state.isBlank()) {
            return false;
        }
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
        pruneSessions();
        int max = Math.max(10, config.maxOidcSessions());
        if (sessions.size() >= max) {
            evictOldestSession();
        }
        String sessionId = UUID.randomUUID().toString();
        OidcSession session = new OidcSession(sessionId, principal, accessToken, idToken, expiresAt, rawClaims);
        sessions.put(sessionId, session);
        return session;
    }

    public Optional<OidcSession> find(String sessionId) {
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

    public OidcSession remove(String sessionId) {
        return sessionId == null ? null : sessions.remove(sessionId);
    }

    public void clear() {
        sessions.clear();
        pendingStates.clear();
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
