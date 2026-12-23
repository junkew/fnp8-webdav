package nl.ecm.gateway.observability;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.filenet.FNClient;
import nl.ecm.gateway.core.lock.DelegatingLockManager;
import nl.ecm.gateway.core.search.OpenSearchClient;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;
import nl.ecm.gateway.security.oidc.OidcSessionStore;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.HealthCheckResponseBuilder;
import org.eclipse.microprofile.health.Liveness;
import org.eclipse.microprofile.health.Readiness;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Kubernetes / OpenShift liveness and readiness probes ({@code /q/health/live}, {@code /q/health/ready}).
 *
 * <p>Readiness validates the active ECM backend, PostgreSQL HikariCP pool (when {@code postgresql}
 * state backend is active), cluster lock/session mode, and virtual-thread bulkhead availability
 * without blocking kubelet probes on optional non-critical dependencies such as OpenSearch.
 */
@ApplicationScoped
public class GatewayHealthChecks {

    private static final Logger LOG = LoggerFactory.getLogger(GatewayHealthChecks.class);

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    FNClient fnClient;

    @Inject
    PostgresDataSourceProvider postgresProvider;

    @Inject
    DelegatingLockManager lockManager;

    @Inject
    OidcSessionStore oidcSessionStore;

    @Inject
    VirtualThreadExecutor virtualThreads;

    @Inject
    OpenSearchClient openSearchClient;

    @Produces
    @Liveness
    @ApplicationScoped
    public HealthCheck liveness() {
        return () -> HealthCheckResponse.named("ecm-gateway-live")
                .up()
                .withData("activeBackendCalls", virtualThreads.activeCount())
                .withData("bulkheadMaxPermits", virtualThreads.maxConcurrentPermits())
                .build();
    }

    @Produces
    @Readiness
    @ApplicationScoped
    public HealthCheck readiness() {
        return () -> {
            HealthCheckResponseBuilder builder = HealthCheckResponse.named("ecm-gateway-ready");
            boolean ready = true;

            String backendName;
            try {
                FilteringDavRepository repo = repositoryRegistry.active();
                backendName = repo.backendName();
                builder.withData("ecmBackend", backendName);
                if ("filenet".equalsIgnoreCase(backendName)) {
                    boolean cpeOk = fnClient.probeReadiness();
                    builder.withData("filenetCpe", cpeOk ? "UP" : "DOWN");
                    if (!cpeOk) {
                        ready = false;
                    }
                }
            } catch (Exception e) {
                LOG.warn("Readiness check failed resolving ECM backend: {}", e.getMessage());
                builder.withData("ecmBackend", "DOWN");
                ready = false;
            }

            boolean pgActive = postgresProvider.isPostgresStateActive();
            builder.withData("stateBackend", pgActive ? "postgresql" : "filesystem");
            builder.withData("lockBackend", lockManager.activeBackendName());
            builder.withData("sessionBackend", oidcSessionStore.isClusterPostgresBacked() ? "postgresql" : "memory");
            if (pgActive) {
                boolean pgOk = postgresProvider.ping();
                builder.withData("postgresql", pgOk ? "UP" : "DOWN");
                if (!pgOk) {
                    ready = false;
                }
            }

            if (openSearchClient != null && openSearchClient.isEnabled()) {
                // Report configuration status without blocking the critical kubelet readiness probe on OpenSearch I/O
                builder.withData("opensearch", "ENABLED");
            }

            boolean saturated = virtualThreads.isSaturated();
            builder.withData("bulkheadSaturated", saturated);
            builder.withData("bulkheadActive", virtualThreads.activeCount());
            builder.withData("bulkheadRejectedTotal", virtualThreads.rejectedCount());

            return ready ? builder.up().build() : builder.down().build();
        };
    }
}
