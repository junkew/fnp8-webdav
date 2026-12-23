package nl.ecm.gateway.backend.filenet;

import java.util.function.Function;

import javax.security.auth.Subject;

import com.filenet.api.core.ObjectStore;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.GatewayPrincipal;

/**
 * Compatibility facade delegating to {@link FNClient}.
 *
 * <p>New code should inject {@link FNClient} directly.
 */
@ApplicationScoped
public class FileNetExecutionBridge {

    @Inject
    FNClient fnClient;

    public FileNetEnvironmentConfig environmentConfig() {
        return fnClient.environmentConfig();
    }

    public <T> T execute(GatewayPrincipal principal, Function<ObjectStore, T> action) {
        return fnClient.execute(principal, action);
    }

    public AuthenticatedScope openScope(GatewayPrincipal principal) {
        return new AuthenticatedScope(fnClient.openScope(principal));
    }

    public boolean probeReadiness() {
        return fnClient.probeReadiness();
    }

    public boolean shouldPropagateOidcToken(GatewayPrincipal principal) {
        return fnClient.shouldPropagateOidcToken(principal);
    }

    public Subject createOidcTokenSubject(GatewayPrincipal principal) {
        return fnClient.createOidcTokenSubject(principal);
    }

    public static boolean isNotFound(Throwable t) {
        return FNClient.isNotFound(t);
    }

    public static DavException mapFileNetException(RuntimeException e) {
        return FNClient.mapFileNetException(e);
    }

    public static final class AuthenticatedScope implements AutoCloseable {
        private final FNClient.AuthenticatedScope delegate;

        AuthenticatedScope(FNClient.AuthenticatedScope delegate) {
            this.delegate = delegate;
        }

        public ObjectStore objectStore() {
            return delegate.objectStore();
        }

        @Override
        public void close() {
            delegate.close();
        }
    }
}
