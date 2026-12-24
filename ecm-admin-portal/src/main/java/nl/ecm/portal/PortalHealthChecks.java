package nl.ecm.portal;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.eclipse.microprofile.health.HealthCheck;
import org.eclipse.microprofile.health.HealthCheckResponse;
import org.eclipse.microprofile.health.HealthCheckResponseBuilder;
import org.eclipse.microprofile.health.Liveness;
import org.eclipse.microprofile.health.Readiness;

/**
 * Kubernetes / OpenShift liveness and readiness probes ({@code /q/health/live}, {@code /q/health/ready})
 * for {@code ecm-admin-portal}.
 *
 * <p>Validates the configured gateway URL syntax and reports upstream TCP reachability; when
 * {@code portal.health.require-upstream=true} (recommended in OpenShift production), an unreachable
 * upstream gateway marks readiness {@code DOWN}.
 */
@ApplicationScoped
public class PortalHealthChecks {

    @Inject
    PortalGatewayProxy proxy;

    @ConfigProperty(name = "portal.health.require-upstream", defaultValue = "false")
    boolean requireUpstream;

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
        return () -> {
            String gatewayUrl = proxy.normalizedGatewayUrl();
            HealthCheckResponseBuilder builder = HealthCheckResponse.named("ecm-admin-portal-ready")
                    .withData("gatewayUrl", gatewayUrl);
            boolean validUri;
            boolean upstreamReachable = false;
            try {
                URI parsed = URI.create(gatewayUrl);
                String scheme = parsed.getScheme();
                String host = parsed.getHost();
                validUri = host != null && !host.isBlank()
                        && ("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme));
                if (validUri && requireUpstream) {
                    int port = parsed.getPort() > 0 ? parsed.getPort() : ("https".equalsIgnoreCase(scheme) ? 443 : 80);
                    upstreamReachable = probeTcp(host, port);
                    builder.withData("upstreamGateway", upstreamReachable ? "UP" : "DOWN");
                }
            } catch (Exception e) {
                validUri = false;
            }
            boolean ready = validUri && (!requireUpstream || upstreamReachable);
            return ready ? builder.up().build() : builder.down().build();
        };
    }

    private static boolean probeTcp(String host, int port) {
        try (Socket sock = new Socket()) {
            sock.connect(new InetSocketAddress(host, port), 1500);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
