package nl.ecm.gateway.core.lock;

import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;

/**
 * Active {@link LockManager} facade routing lock operations to either {@link InMemoryLockManager}
 * (single-pod / local dev / tests) or {@link PostgresLockManager} (multi-pod OpenShift cluster).
 */
public class DelegatingLockManager implements LockManager {

    private final GatewayConfig config;
    private final PostgresDataSourceProvider postgresProvider;
    private final InMemoryLockManager inMemoryLockManager;
    private final PostgresLockManager postgresLockManager;

    public DelegatingLockManager(
            GatewayConfig config,
            PostgresDataSourceProvider postgresProvider,
            InMemoryLockManager inMemoryLockManager,
            PostgresLockManager postgresLockManager
    ) {
        this.config = config;
        this.postgresProvider = postgresProvider;
        this.inMemoryLockManager = inMemoryLockManager;
        this.postgresLockManager = postgresLockManager;
    }

    public LockManager active() {
        String configured = config != null && config.cluster() != null && config.cluster().lockBackend() != null
                ? config.cluster().lockBackend().trim().toLowerCase(Locale.ROOT)
                : "auto";
        if ("postgresql".equals(configured) || "postgres".equals(configured)) {
            return postgresLockManager;
        }
        if ("memory".equals(configured)) {
            return inMemoryLockManager;
        }
        return postgresProvider != null && postgresProvider.isPostgresStateActive()
                ? postgresLockManager
                : inMemoryLockManager;
    }

    public String activeBackendName() {
        return active() == postgresLockManager ? "postgresql" : "memory";
    }

    @Override
    public DavLock acquire(DavPath path, String scope, String depth, String owner, long timeoutSeconds, String actor) {
        return active().acquire(path, scope, depth, owner, timeoutSeconds, actor);
    }

    @Override
    public DavLock acquireWithToken(
            DavPath path,
            String explicitToken,
            String scope,
            String depth,
            String owner,
            long timeoutSeconds,
            String actor
    ) {
        return active().acquireWithToken(path, explicitToken, scope, depth, owner, timeoutSeconds, actor);
    }

    @Override
    public DavLock refresh(DavPath path, String token, long timeoutSeconds) {
        return active().refresh(path, token, timeoutSeconds);
    }

    @Override
    public DavLock relock(
            DavPath path,
            String oldToken,
            String newToken,
            String owner,
            long timeoutSeconds,
            String actor
    ) {
        return active().relock(path, oldToken, newToken, owner, timeoutSeconds, actor);
    }

    @Override
    public Optional<DavLock> unlock(DavPath path, String token) {
        return active().unlock(path, token);
    }

    @Override
    public List<DavLock> activeLocksFor(DavPath path) {
        return active().activeLocksFor(path);
    }

    @Override
    public Optional<DavLock> findActiveExclusiveLock(DavPath path) {
        return active().findActiveExclusiveLock(path);
    }

    @Override
    public void assertUnlockedOrTokenValid(DavPath path, Set<String> submittedTokens) {
        active().assertUnlockedOrTokenValid(path, submittedTokens);
    }

    @Override
    public void assertSubtreeUnlockedOrTokenValid(DavPath rootPath, Set<String> submittedTokens) {
        active().assertSubtreeUnlockedOrTokenValid(rootPath, submittedTokens);
    }

    @Override
    public void markModified(DavPath path, Set<String> submittedTokens) {
        active().markModified(path, submittedTokens);
    }
}
