package nl.fnp8.webdav.http;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.vertx.core.http.HttpMethod;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.fnp8.webdav.spi.DavRepository;
import org.jboss.logging.Logger;

/**
 * Discovers all CDI {@link WebDavMethodHandler} and {@link DavCapabilityProvider} beans at startup.
 *
 * <p>Adding a new RFC module only requires adding CDI beans implementing these interfaces;
 * routing and {@code OPTIONS} discovery happen automatically.
 */
@ApplicationScoped
public class WebDavMethodRegistry {

    private static final Logger LOG = Logger.getLogger(WebDavMethodRegistry.class);

    @Inject
    Instance<WebDavMethodHandler> discoveredHandlers;

    @Inject
    Instance<DavCapabilityProvider> capabilityProviders;

    private final Map<HttpMethod, WebDavMethodHandler> handlers = new LinkedHashMap<>();

    @PostConstruct
    void init() {
        List<WebDavMethodHandler> sorted = new ArrayList<>();
        discoveredHandlers.forEach(sorted::add);
        sorted.sort(Comparator.comparing(h -> h.method().name()));

        for (WebDavMethodHandler handler : sorted) {
            WebDavMethodHandler previous = handlers.put(handler.method(), handler);
            if (previous != null) {
                LOG.warnf("Duplicate WebDAV handler for %s: %s replaced by %s",
                        handler.method().name(), previous.getClass().getSimpleName(), handler.getClass().getSimpleName());
            }
        }
        LOG.infof("Registered %d WebDAV method handlers: %s", handlers.size(), handlers.keySet());
    }

    public Collection<WebDavMethodHandler> allHandlers() {
        return handlers.values();
    }

    public String allowHeader(DavRepository repo) {
        boolean readOnly = repo.isReadOnly();
        return handlers.values().stream()
                .filter(h -> !readOnly || !h.isWriteOperation())
                .map(h -> h.method().name())
                .sorted()
                .reduce((a, b) -> a + ", " + b)
                .orElse("OPTIONS");
    }

    public String davComplianceHeader(DavRepository repo) {
        Set<String> tokens = new LinkedHashSet<>();
        for (DavCapabilityProvider provider : capabilityProviders) {
            tokens.addAll(provider.capabilities(repo));
        }
        return String.join(", ", tokens);
    }
}
