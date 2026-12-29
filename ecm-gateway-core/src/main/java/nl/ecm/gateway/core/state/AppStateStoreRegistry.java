package nl.ecm.gateway.core.state;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import nl.ecm.gateway.core.config.GatewayConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * CDI Plugin Registry selecting the active {@link AppStateStore} ({@code filesystem} for fast local
 * development or {@code postgresql} for MicroShift/production) via {@code gateway.state.backend}.
 */
public class AppStateStoreRegistry {

    private static final Logger LOG = LoggerFactory.getLogger(AppStateStoreRegistry.class);

    private final GatewayConfig config;
    private final List<AppStateStore> stores;

    private volatile Map<String, AppStateStore> indexed;
    private volatile String activeOverride;

    public AppStateStoreRegistry(GatewayConfig config, List<AppStateStore> stores) {
        this.config = config;
        this.stores = stores == null ? List.of() : List.copyOf(stores);
    }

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
