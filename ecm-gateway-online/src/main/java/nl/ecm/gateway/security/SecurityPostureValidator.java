package nl.ecm.gateway.security;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

import io.quarkus.runtime.LaunchMode;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.observability.QuarkusRuntimeModeBridge;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Fail-Fast production startup guard preventing accidental deployment of development-only
 * security relaxations (plain HTTP, {@code service-account}, {@code dev-users}/{@code hybrid},
 * trust-all TLS, or weak/default HMAC secrets).
 */
@ApplicationScoped
public class SecurityPostureValidator {

    private static final Logger LOG = LoggerFactory.getLogger(SecurityPostureValidator.class);

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    WopiConfig wopiConfig;

    void onStartup(@Observes StartupEvent event) {
        QuarkusRuntimeModeBridge.register();
        RuntimeMode mode = RuntimeMode.current();
        List<String> violations = evaluateViolations(mode, gatewayConfig, wopiConfig);
        if (!violations.isEmpty()) {
            String summary = String.join("; ", violations);
            throw new IllegalStateException("Refusing to start in " + mode + " mode due to insecure configuration: " + summary);
        }
        LOG.info("Security posture validated (launchMode={}, requireHttps={}, webdavAuth={}, wopiAuth={})",
                mode, gatewayConfig.security().requireHttps(), gatewayConfig.webdav().authMode(), wopiConfig.authMode());
    }

    public List<String> evaluateViolations(LaunchMode mode, GatewayConfig gw, WopiConfig wopi) {
        return evaluateViolations(QuarkusRuntimeModeBridge.toRuntimeMode(mode), gw, wopi);
    }

    public List<String> evaluateViolations(RuntimeMode mode, GatewayConfig gw, WopiConfig wopi) {
        if (mode != RuntimeMode.PRODUCTION || gw.security().allowInsecureDevModes()) {
            return List.of();
        }
        List<String> violations = new ArrayList<>();

        if (!gw.security().requireHttps()) {
            violations.add("gateway.security.require-https must be true in production");
        }
        String davAuth = gw.webdav().authMode() == null ? "" : gw.webdav().authMode().trim().toLowerCase(Locale.ROOT);
        if (!"oidc-token".equals(davAuth) && !"oidc".equals(davAuth) && !"basic-passthrough".equals(davAuth)) {
            violations.add("gateway.webdav.auth-mode='" + davAuth
                    + "' is not allowed in production (allowed: 'oidc-token', 'oidc', 'basic-passthrough')");
        }
        String backend = gw.backend() == null ? "" : gw.backend().trim().toLowerCase(Locale.ROOT);
        if ("memory".equals(backend) || "in-memory".equals(backend)) {
            violations.add("gateway.backend=" + backend + " is not allowed in production");
        }
        String stateBackend = gw.state() != null && gw.state().backend() != null
                ? gw.state().backend().trim().toLowerCase(Locale.ROOT)
                : "";
        if (!"postgresql".equals(stateBackend) && !"postgres".equals(stateBackend)
                && !"pg".equals(stateBackend) && !"jdbc".equals(stateBackend)) {
            violations.add("gateway.state.backend='" + stateBackend
                    + "' is not safe for multi-pod production (use 'postgresql')");
        } else if (gw.state() != null && gw.state().postgres() != null) {
            String jdbcUrl = gw.state().postgres().jdbcUrl().orElse("");
            if (jdbcUrl.isBlank()) {
                violations.add("gateway.state.postgres.jdbc-url must be configured in production");
            } else if (jdbcUrl.toLowerCase(Locale.ROOT).contains("sslmode=disable")) {
                violations.add("gateway.state.postgres.jdbc-url must not use sslmode=disable in production");
            }
        }
        String lockBackend = gw.cluster() != null && gw.cluster().lockBackend() != null
                ? gw.cluster().lockBackend().trim().toLowerCase(Locale.ROOT)
                : "auto";
        if ("memory".equals(lockBackend) || "in-memory".equals(lockBackend)
                || (!"auto".equals(lockBackend) && !"postgresql".equals(lockBackend) && !"postgres".equals(lockBackend))) {
            violations.add("gateway.cluster.lock-backend='" + lockBackend
                    + "' is not allowed in multi-pod production (use 'auto' or 'postgresql')");
        }
        String sessionBackend = gw.cluster() != null && gw.cluster().sessionBackend() != null
                ? gw.cluster().sessionBackend().trim().toLowerCase(Locale.ROOT)
                : "auto";
        if ("memory".equals(sessionBackend) || "in-memory".equals(sessionBackend)
                || (!"auto".equals(sessionBackend) && !"postgresql".equals(sessionBackend) && !"postgres".equals(sessionBackend))) {
            violations.add("gateway.cluster.session-backend='" + sessionBackend
                    + "' is not allowed in multi-pod production (use 'auto' or 'postgresql')");
        }
        if (gw.opensearch() != null && gw.opensearch().enabled()) {
            String osUrl = gw.opensearch().url() == null ? "" : gw.opensearch().url().trim().toLowerCase(Locale.ROOT);
            if (!osUrl.startsWith("https://")) {
                violations.add("gateway.opensearch.url must use https:// in production");
            }
        }
        if (wopi.enabled()) {
            String wopiAuth = wopi.authMode() == null ? "" : wopi.authMode().trim().toLowerCase(Locale.ROOT);
            if (!"oidc".equals(wopiAuth)) {
                violations.add("wopi.auth-mode='" + wopiAuth + "' is not allowed in production (use 'oidc')");
            }
            if (wopi.oidcDisableSslVerification()) {
                violations.add("wopi.oidc-disable-ssl-verification=true is not allowed in production");
            }
            String secret = wopi.tokenSecret() == null ? "" : wopi.tokenSecret();
            String lowerSecret = secret.toLowerCase(Locale.ROOT);
            if (secret.length() < 32
                    || lowerSecret.contains("dev-secret")
                    || lowerSecret.contains("dev-token-secret")
                    || lowerSecret.contains("test-token-secret")
                    || lowerSecret.contains("do-not-use-in-prod")
                    || lowerSecret.contains("changeit")) {
                violations.add("wopi.token-secret must be a strong >= 32-char non-default secret in production");
            }
            if (wopi.oidcIssuer().isEmpty() || wopi.oidcIssuer().get().isBlank()
                    || !wopi.oidcIssuer().get().trim().toLowerCase(Locale.ROOT).startsWith("https://")) {
                violations.add("wopi.oidc-issuer must be configured with https:// in production");
            }
            if (wopi.oidcClientId().isEmpty() || wopi.oidcClientId().get().isBlank()) {
                violations.add("wopi.oidc-client-id must be configured in production");
            }
            if (wopi.hostUrl() != null && !wopi.hostUrl().trim().toLowerCase(Locale.ROOT).startsWith("https://")) {
                violations.add("wopi.host-url must use https:// in production");
            }
            if (wopi.collaboraUrl() != null && !wopi.collaboraUrl().trim().toLowerCase(Locale.ROOT).startsWith("https://")) {
                violations.add("wopi.collabora-url must use https:// in production");
            }
            if (wopi.readerRoles() != null && wopi.readerRoles().stream()
                    .anyMatch(r -> "default-roles-master".equalsIgnoreCase(r == null ? "" : r.trim()))) {
                violations.add("wopi.reader-roles must not include 'default-roles-master' in production");
            }
        }
        return violations;
    }
}
