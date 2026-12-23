package nl.ecm.gateway.observability;

import io.quarkus.runtime.LaunchMode;
import io.quarkus.runtime.Startup;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.config.RuntimeMode;

/**
 * Single Quarkus-specific bridge wiring {@link LaunchMode} into the framework-agnostic
 * {@link RuntimeMode} abstraction.
 */
@Startup
@ApplicationScoped
public class QuarkusRuntimeModeBridge {

    static {
        register();
    }

    @PostConstruct
    void init() {
        register();
    }

    public static void register() {
        RuntimeMode.registerProvider(() -> toRuntimeMode(LaunchMode.current()));
    }

    public static RuntimeMode toRuntimeMode(LaunchMode launchMode) {
        if (launchMode == null) {
            return RuntimeMode.DEVELOPMENT;
        }
        return switch (launchMode) {
            case NORMAL -> RuntimeMode.PRODUCTION;
            case TEST -> RuntimeMode.TEST;
            default -> RuntimeMode.DEVELOPMENT;
        };
    }
}
