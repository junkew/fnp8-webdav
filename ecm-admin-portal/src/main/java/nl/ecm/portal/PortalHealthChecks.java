package nl.ecm.portal;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.Liveness;
import org.eclipse.microprofile.health.Readiness;

/**
 * Kubernetes / OpenShift liveness and readiness probes ({@code /q/health/live}, {@code /q/health/ready})
 * for {@code ecm-admin-portal}.
 */
@ApplicationScoped
public class PortalHealthChecks {

    @Inject
    PortalGatewayProxy proxy;

    @Produces
    @Liveness
    @ApplicationScoped
    public HealthCheck liveness() {
        return () -> HealthCheckResponse.named("ecm-admin-portal-live").up().build();
    }

    @Produces
    @Readiness
    @ApplicationScoped
    public HealthCheck readiness() {
        return () -> HealthCheckResponse.named("ecm-admin-portal-ready")
                .up()
                .withData("gatewayUrl", proxy.normalizedGatewayUrl())
                .build();
    }
}
