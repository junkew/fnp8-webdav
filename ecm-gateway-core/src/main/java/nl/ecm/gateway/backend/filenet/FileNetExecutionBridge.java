package nl.ecm.gateway.backend.filenet;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.function.Function;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.Subject;

import com.filenet.api.authentication.OpenTokenCredentials;
import com.filenet.api.core.Connection;
import com.filenet.api.core.Domain;
import com.filenet.api.core.Factory;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.exception.EngineRuntimeException;
import com.filenet.api.exception.ExceptionCode;
import com.filenet.api.util.UserContext;
import io.quarkus.runtime.LaunchMode;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import org.jboss.logging.Logger;

/**
 * Isolates blocking FileNet P8 {@code Jace.jar} calls and strictly scopes thread-local {@link UserContext}
 * push/pop per request.
 *
 * <p>TLS trust-all fallback is strictly blocked in production ({@code LaunchMode.NORMAL}) and on
 * {@code prod} FileNet tiers.
 */
@ApplicationScoped
public class FileNetExecutionBridge {

    private static final Logger LOG = Logger.getLogger(FileNetExecutionBridge.class);
    private static final String JAAS_PROP = "java.security.auth.login.config";

    @Inject
    GatewayConfig gatewayConfig;

    private volatile FileNetEnvironmentConfig envConfig;
    private volatile boolean sslInitialized;

    public FileNetEnvironmentConfig environmentConfig() {
        FileNetEnvironmentConfig cfg = envConfig;
        if (cfg == null) {
            synchronized (this) {
                cfg = envConfig;
                if (cfg == null) {
                    cfg = FileNetEnvironmentConfig.load(
                            gatewayConfig.filenet().env(),
                            gatewayConfig.filenet().configFile().orElse(null)
                    );
                    envConfig = cfg;
                    LOG.infof("Loaded FileNet environment profile: %s", cfg);
                }
            }
        }
        return cfg;
    }

    public <T> T execute(GatewayPrincipal principal, Function<ObjectStore, T> action) {
        AuthenticatedScope scope = openScope(principal);
        try {
            return action.apply(scope.objectStore());
        } finally {
            scope.close();
        }
    }

    public AuthenticatedScope openScope(GatewayPrincipal principal) {
        FileNetEnvironmentConfig cfg = environmentConfig();
        boolean useOidcToken = shouldPropagateOidcToken(principal);
        boolean passthrough = !useOidcToken && principal != null && principal.isBasicPassthrough();
        cfg.validateForConnection(!passthrough && !useOidcToken);

        configureJaasAndSsl(cfg);

        String targetUri = (useOidcToken && gatewayConfig != null && gatewayConfig.filenet().oidcUri().isPresent())
                ? FileNetEnvironmentConfig.normalizeWsiUri(gatewayConfig.filenet().oidcUri().get())
                : cfg.uri();

        Connection connection = Factory.Connection.getConnection(targetUri);
        Subject subject = useOidcToken
                ? createOidcTokenSubject(principal)
                : UserContext.createSubject(
                        connection,
                        passthrough ? principal.userId() : cfg.username(),
                        passthrough ? principal.delegatedPassword() : cfg.password(),
                        cfg.stanza()
                );

        UserContext uc = UserContext.get();
        uc.pushSubject(subject);
        try {
            boolean eager = gatewayConfig != null && gatewayConfig.filenet().eagerFetchObjectStore();
            Domain domain = eager
                    ? Factory.Domain.fetchInstance(connection, null, null)
                    : Factory.Domain.getInstance(connection, null);
            ObjectStore os = eager
                    ? Factory.ObjectStore.fetchInstance(domain, cfg.objectStoreName(), null)
                    : Factory.ObjectStore.getInstance(domain, cfg.objectStoreName());
            return new AuthenticatedScope(os);
        } catch (RuntimeException e) {
            uc.popSubject();
            throw mapFileNetException(e);
        }
    }

    /**
     * Lightweight readiness check for Kubernetes/OpenShift {@code /q/health/ready} when the
     * {@code filenet} backend is active. Uses {@code fetchInstance} to confirm live CPE connectivity.
     */
    public boolean probeReadiness() {
        try {
            FileNetEnvironmentConfig cfg = environmentConfig();
            if (cfg.uri() == null || cfg.uri().isBlank() || cfg.objectStoreName() == null || cfg.objectStoreName().isBlank()) {
                return false;
            }
            if (cfg.username() == null || cfg.username().isBlank() || cfg.password() == null || cfg.password().isBlank()) {
                // OIDC-only deployment without a static service-account credential: config profile is valid
                return true;
            }
            configureJaasAndSsl(cfg);
            Connection connection = Factory.Connection.getConnection(cfg.uri());
            Subject subject = UserContext.createSubject(connection, cfg.username(), cfg.password(), cfg.stanza());
            UserContext uc = UserContext.get();
            uc.pushSubject(subject);
            try {
                Domain domain = Factory.Domain.fetchInstance(connection, null, null);
                Factory.ObjectStore.fetchInstance(domain, cfg.objectStoreName(), null);
                return true;
            } finally {
                uc.popSubject();
            }
        } catch (Exception e) {
            LOG.warnf("FileNet CPE readiness probe failed: %s", e.getMessage());
            return false;
        }
    }

    public boolean shouldPropagateOidcToken(GatewayPrincipal principal) {
        boolean enabled = gatewayConfig == null || gatewayConfig.filenet().propagateOidcToken();
        return enabled
                && principal != null
                && principal.isKeycloakOidc()
                && principal.bearerToken() != null
                && !principal.bearerToken().isBlank();
    }

    public Subject createOidcTokenSubject(GatewayPrincipal principal) {
        String customHeader = (gatewayConfig != null && gatewayConfig.filenet().oidcTokenHeader().isPresent())
                ? gatewayConfig.filenet().oidcTokenHeader().get().trim()
                : null;
        String token = principal.bearerToken().trim();
        OpenTokenCredentials creds;
        if (customHeader != null && !customHeader.isEmpty()) {
            String headerValue = "Authorization".equalsIgnoreCase(customHeader) && !token.regionMatches(true, 0, "Bearer ", 0, 7)
                    ? "Bearer " + token
                    : token;
            creds = new OpenTokenCredentials(principal.userId(), headerValue, null, customHeader);
        } else {
            creds = new OpenTokenCredentials(principal.userId(), token, null);
        }
        Subject subject = new Subject();
        subject.getPrivateCredentials().add(creds);
        LOG.debugf("Created passwordless FileNet CPE OpenTokenCredentials Subject for user='%s' (customHeader=%s)",
                principal.userId(), customHeader == null ? "default" : customHeader);
        return subject;
    }

    private void configureJaasAndSsl(FileNetEnvironmentConfig cfg) {
        String existingJaas = System.getProperty(JAAS_PROP);
        if ((existingJaas == null || existingJaas.isBlank()) && cfg.jaasConfigPath() != null) {
            System.setProperty(JAAS_PROP, cfg.jaasConfigPath());
        }
        if (cfg.disableSslVerification() && !sslInitialized) {
            if ("prod".equalsIgnoreCase(cfg.tier()) || LaunchMode.current() == LaunchMode.NORMAL) {
                throw new IllegalStateException(
                        "Refusing to disable SSL verification for FileNet in production (tier=" + cfg.tier() + ")"
                );
            }
            synchronized (this) {
                if (!sslInitialized) {
                    disableSslVerification();
                    sslInitialized = true;
                }
            }
        }
    }

    private static void disableSslVerification() {
        try {
            TrustManager[] trustAll = {
                    new X509TrustManager() {
                        @Override
                        public X509Certificate[] getAcceptedIssuers() {
                            return new X509Certificate[0];
                        }

                        @Override
                        public void checkClientTrusted(X509Certificate[] certs, String authType) {
                        }

                        @Override
                        public void checkServerTrusted(X509Certificate[] certs, String authType) {
                        }
                    }
            };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAll, new SecureRandom());
            HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
            HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);
            LOG.warn("SSL certificate verification disabled for non-prod FileNet dev environment.");
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to disable SSL verification", e);
        }
    }

    public static boolean isNotFound(Throwable t) {
        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof EngineRuntimeException ere) {
                ExceptionCode code = ere.getExceptionCode();
                if (code == ExceptionCode.E_OBJECT_NOT_FOUND
                        || (code != null && "E_OBJECT_NOT_FOUND".equals(code.getKey()))) {
                    return true;
                }
            }
            cur = cur.getCause();
        }
        return false;
    }

    public static DavException mapFileNetException(RuntimeException e) {
        if (e instanceof DavException dav) {
            return dav;
        }
        if (e instanceof EngineRuntimeException ere && ere.getExceptionCode() != null) {
            ExceptionCode code = ere.getExceptionCode();
            String key = code.getKey();
            if (code == ExceptionCode.E_OBJECT_NOT_FOUND || "E_OBJECT_NOT_FOUND".equals(key)) {
                return DavException.notFound(ere.getMessage());
            }
            if (code == ExceptionCode.E_NOT_AUTHENTICATED || "E_NOT_AUTHENTICATED".equals(key)) {
                return DavException.unauthorized(ere.getMessage());
            }
            if (code == ExceptionCode.E_ACCESS_DENIED || "E_ACCESS_DENIED".equals(key)) {
                return DavException.forbidden(ere.getMessage());
            }
            if (code == ExceptionCode.E_NOT_UNIQUE || "E_NOT_UNIQUE".equals(key)) {
                return DavException.conflict(ere.getMessage());
            }
        }
        String msg = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        return DavException.internalError("FileNet error: " + msg, e);
    }

    public static final class AuthenticatedScope implements AutoCloseable {
        private final ObjectStore objectStore;
        private boolean closed;

        AuthenticatedScope(ObjectStore objectStore) {
            this.objectStore = objectStore;
        }

        public ObjectStore objectStore() {
            return objectStore;
        }

        @Override
        public void close() {
            if (!closed) {
                closed = true;
                UserContext.get().popSubject();
            }
        }
    }
}
