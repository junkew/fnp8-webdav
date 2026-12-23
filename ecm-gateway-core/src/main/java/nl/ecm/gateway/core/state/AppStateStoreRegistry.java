package nl.ecm.gateway.core.state;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * CDI Plugin Registry selecting the active {@link AppStateStore} ({@code filesystem} for fast local
 * development or {@code postgresql} for MicroShift/production) via {@code gateway.state.backend}.
 */
@ApplicationScoped
public class AppStateStoreRegistry {

    private static final Logger LOG = LoggerFactory.getLogger(AppStateStoreRegistry.class);

    @Inject
    GatewayConfig config;

    @Inject
    Instance<AppStateStore> stores;

    private volatile Map<String, AppStateStore> indexed;
    private volatile String activeOverride;

    public void setActiveOverride(String backendName) {
        this.activeOverride = backendName;
    }

    public AppStateStore active() {
        String requested = (activeOverride != null && !activeOverride.isBlank())
                ? activeOverride
                : (config.state().backend() == null ? "filesystem" : config.state().backend());
        String key = requested.trim().toLowerCase(Locale.ROOT);
        AppStateStore found = index().get(key);
        if (found == null) {
            throw new IllegalStateException(
                    "Unknown gateway.state.backend='" + requested + "'. Available: " + index().keySet()
            );
        }
        return found;
    }

    private Map<String, AppStateStore> index() {
        Map<String, AppStateStore> map = indexed;
        if (map == null) {
            synchronized (this) {
                map = indexed;
                if (map == null) {
                    Map<String, AppStateStore> built = new LinkedHashMap<>();
                    for (AppStateStore store : stores) {
                        built.put(store.backendName().toLowerCase(Locale.ROOT), store);
                        for (String alias : store.aliases()) {
                            built.put(alias.toLowerCase(Locale.ROOT), store);
                        }
                    }
                    LOG.info("AppStateStoreRegistry discovered state backends={}", built.keySet());
                    indexed = built;
                    map = built;
                }
            }
        }
        return map;
    }
}
