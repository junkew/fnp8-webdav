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
        if ("service-account".equals(davAuth)) {
            violations.add("gateway.webdav.auth-mode=service-account is not allowed in production");
        }
        if (wopi.enabled()) {
            String wopiAuth = wopi.authMode() == null ? "" : wopi.authMode().trim().toLowerCase(Locale.ROOT);
            if ("dev-users".equals(wopiAuth) || "hybrid".equals(wopiAuth)) {
                violations.add("wopi.auth-mode=" + wopiAuth + " is not allowed in production (use 'oidc')");
            }
            if (wopi.oidcDisableSslVerification()) {
                violations.add("wopi.oidc-disable-ssl-verification=true is not allowed in production");
            }
            String secret = wopi.tokenSecret() == null ? "" : wopi.tokenSecret();
            if (secret.length() < 32 || secret.toLowerCase(Locale.ROOT).contains("dev-secret")) {
                violations.add("wopi.token-secret must be a strong >= 32-char secret in production");
            }
        }
        return violations;
    }
}
