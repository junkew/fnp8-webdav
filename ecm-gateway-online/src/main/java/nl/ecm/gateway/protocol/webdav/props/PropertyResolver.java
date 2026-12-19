package nl.ecm.gateway.protocol.webdav.props;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.protocol.webdav.xml.PropfindRequest;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPropertyName;

/**
 * Coordinates all discovered CDI {@link PropertyProvider} beans when evaluating {@code PROPFIND}.
 */
@ApplicationScoped
public class PropertyResolver {

    @Inject
    Instance<PropertyProvider> providers;

    public ResolvedProperties resolve(DavNode node, PropfindRequest request) {
        Map<DavPropertyName, DavPropertyValue> found = new LinkedHashMap<>();
        List<DavPropertyName> notFound = new ArrayList<>();

        switch (request.mode()) {
            case PROPNAME -> {
                for (DavPropertyName name : collectAllNames(node)) {
                    found.put(name, DavPropertyValue.xml(""));
                }
            }
            case ALLPROP -> {
                for (DavPropertyName name : collectAllNames(node)) {
                    readFromProviders(node, name).ifPresent(val -> found.put(name, val));
                }
            }
            case PROP -> {
                for (DavPropertyName name : request.requestedProperties()) {
                    Optional<DavPropertyValue> value = readFromProviders(node, name);
                    if (value.isPresent()) {
                        found.put(name, value.get());
                    } else {
                        notFound.add(name);
                    }
                }
            }
        }

        return new ResolvedProperties(found, notFound);
    }

    private Set<DavPropertyName> collectAllNames(DavNode node) {
        Set<DavPropertyName> names = new LinkedHashSet<>();
        for (PropertyProvider provider : providers) {
            names.addAll(provider.allPropNames(node));
        }
        return names;
    }

    private Optional<DavPropertyValue> readFromProviders(DavNode node, DavPropertyName name) {
        for (PropertyProvider provider : providers) {
            Optional<DavPropertyValue> val = provider.read(node, name);
            if (val.isPresent()) {
                return val;
            }
        }
        return Optional.empty();
    }

    public record ResolvedProperties(
            Map<DavPropertyName, DavPropertyValue> found,
            List<DavPropertyName> notFound
    ) {
    }
}
