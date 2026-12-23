package nl.ecm.gateway.protocol.webdav;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import io.vertx.core.http.HttpMethod;
import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.port.DavRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Dynamically discovers all {@link WebDavMethodHandler} and {@link DavCapabilityProvider} CDI beans.
 */
@ApplicationScoped
public class WebDavMethodRegistry {

    private static final Logger LOG = LoggerFactory.getLogger(WebDavMethodRegistry.class);

    @Inject
    Instance<WebDavMethodHandler> discoveredHandlers;

    @Inject
    Instance<DavCapabilityProvider> capabilityProviders;

    private final Map<HttpMethod, WebDavMethodHandler> handlers = new LinkedHashMap<>();

    @PostConstruct
    void init() {
        List<WebDavMethodHandler> sorted = new ArrayList<>();
        for (WebDavMethodHandler h : discoveredHandlers) {
            sorted.add(h);
        }
        sorted.sort(Comparator.comparing(h -> h.method().name()));
        for (WebDavMethodHandler h : sorted) {
            handlers.put(h.method(), h);
        }
        LOG.info("Registered {} WebDAV method handlers: {}",
                handlers.size(), handlers.keySet().stream().map(HttpMethod::name).toList());
    }

    public Collection<WebDavMethodHandler> allHandlers() {
        return handlers.values();
    }

    public String allowHeader(DavRepository repository) {
        boolean readOnly = repository.isReadOnly();
        return handlers.values().stream()
                .filter(h -> !readOnly || !h.isWriteOperation())
                .map(h -> h.method().name())
                .sorted()
                .collect(Collectors.joining(", "));
    }

    public String davComplianceHeader(DavRepository repository) {
        Set<String> tokens = new LinkedHashSet<>();
        for (DavCapabilityProvider provider : capabilityProviders) {
            tokens.addAll(provider.capabilities(repository));
        }
        return String.join(", ", tokens);
    }
}
