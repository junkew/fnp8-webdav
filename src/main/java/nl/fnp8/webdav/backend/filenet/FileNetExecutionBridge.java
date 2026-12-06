package nl.fnp8.webdav.backend.filenet;

import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.function.Function;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.security.auth.Subject;

import com.filenet.api.core.Connection;
import com.filenet.api.core.Domain;
import com.filenet.api.core.Factory;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.exception.EngineRuntimeException;
import com.filenet.api.exception.ExceptionCode;
import com.filenet.api.util.UserContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavPrincipal;
import org.jboss.logging.Logger;

/**
 * Isolates blocking FileNet P8 {@code Jace.jar} calls and strictly scopes thread-local {@link UserContext}
 * push/pop per request (supporting both service-account and Basic-Auth passthrough modes).
 */
@ApplicationScoped
public class FileNetExecutionBridge {

    private static final Logger LOG = Logger.getLogger(FileNetExecutionBridge.class);
    private static final String JAAS_PROP = "java.security.auth.login.config";

    @Inject
    WebDavConfig webDavConfig;

    private volatile FileNetEnvironmentConfig envConfig;
    private volatile boolean sslInitialized;

    public FileNetEnvironmentConfig environmentConfig() {
        FileNetEnvironmentConfig cfg = envConfig;
        if (cfg == null) {
            synchronized (this) {
                cfg = envConfig;
                if (cfg == null) {
                    cfg = FileNetEnvironmentConfig.load(
                            webDavConfig.filenet().env(),
                            webDavConfig.filenet().configFile().orElse(null)
                    );
                    envConfig = cfg;
                    LOG.infof("Loaded FileNet environment profile: %s", cfg);
                }
            }
        }
        return cfg;
    }

    /**
     * Executes {@code action} with an authenticated FileNet {@link ObjectStore} bound to the current
     * Virtual Thread's {@link UserContext}, guaranteeing {@code popSubject()} in {@code finally}.
     */
    public <T> T execute(DavPrincipal principal, Function<ObjectStore, T> action) {
        AuthenticatedScope scope = openScope(principal);
        try {
            return action.apply(scope.objectStore());
        } finally {
            scope.close();
        }
    }

    /**
     * Opens a FileNet {@link UserContext} scope that remains active until {@link AuthenticatedScope#close()}
     * is called — used for zero-copy streaming downloads ({@code ContentTransfer.accessContentStream()}).
     */
    public AuthenticatedScope openScope(DavPrincipal principal) {
        FileNetEnvironmentConfig cfg = environmentConfig();
        boolean passthrough = principal != null && principal.passthroughCredentials();
        cfg.validateForConnection(!passthrough);

        configureJaasAndSsl(cfg);

        String user = passthrough ? principal.username() : cfg.username();
        String pass = passthrough ? principal.password() : cfg.password();

        Connection connection = Factory.Connection.getConnection(cfg.uri());
        Subject subject = UserContext.createSubject(connection, user, pass, cfg.stanza());
        UserContext uc = UserContext.get();
        uc.pushSubject(subject);
        try {
            Domain domain = Factory.Domain.fetchInstance(connection, null, null);
            ObjectStore os = Factory.ObjectStore.fetchInstance(domain, cfg.objectStoreName(), null);
            return new AuthenticatedScope(os);
        } catch (RuntimeException e) {
            uc.popSubject();
            throw mapFileNetException(e);
        }
    }

    private void configureJaasAndSsl(FileNetEnvironmentConfig cfg) {
        String existingJaas = System.getProperty(JAAS_PROP);
        if ((existingJaas == null || existingJaas.isBlank()) && cfg.jaasConfigPath() != null) {
            System.setProperty(JAAS_PROP, cfg.jaasConfigPath());
        }
        if (cfg.disableSslVerification() && !sslInitialized) {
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
            LOG.warn("SSL certificate verification disabled for non-prod FileNet environment.");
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
