package nl.ecm.gateway.core.service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.convention.ShortLivedPathAliasCache;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DocumentMetadataValidator;
import nl.ecm.gateway.core.port.MetadataEnricher;
import nl.ecm.gateway.core.port.NamingConventionRule;
import nl.ecm.gateway.core.port.NodeVisibilityPolicy;
import nl.ecm.gateway.core.port.NodeWritePolicy;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.StagedTempFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Plugin Registry (Open/Closed Principle) discovering all {@link DavRepository},
 * {@link NodeVisibilityPolicy}, {@link NodeWritePolicy}, {@link NamingConventionRule},
 * {@link MetadataEnricher}, and {@link DocumentMetadataValidator} CDI beans automatically.
 *
 * <p>Adding a new ECM adapter (e.g. OpenText Content Server / Extended ECM) or a new naming
 * convention / metadata enricher requires only adding a new {@code @ApplicationScoped} bean —
 * zero changes to core, WebDAV, or WOPI.
 */
public class RepositoryRegistry {

    private static final Logger LOG = LoggerFactory.getLogger(RepositoryRegistry.class);

    private final GatewayConfig config;
    private final ShortLivedPathAliasCache aliasCache;
    private final AppStateStoreRegistry stateStoreRegistry;

    private final Map<String, DavRepository> byNameOrAlias = new LinkedHashMap<>();
    private final List<NodeVisibilityPolicy> visibilityPolicies = new ArrayList<>();
    private final List<NodeWritePolicy> writePolicies = new ArrayList<>();
    private final List<NamingConventionRule> namingRules = new ArrayList<>();
    private final List<MetadataEnricher> metadataEnrichers = new ArrayList<>();
    private final Map<String, DocumentMetadataValidator> validatorsByBackend = new LinkedHashMap<>();
    private final ConcurrentHashMap<String, FilteringDavRepository.CachedFolder> sharedFolderCache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, StagedTempFile> sharedMemoryTempStaging = new ConcurrentHashMap<>();

    public RepositoryRegistry(
            GatewayConfig config,
            List<DavRepository> discoveredRepositories,
            List<NodeVisibilityPolicy> discoveredVisibilityPolicies,
            List<NodeWritePolicy> discoveredWritePolicies,
            List<NamingConventionRule> discoveredNamingRules,
            List<MetadataEnricher> discoveredMetadataEnrichers,
            List<DocumentMetadataValidator> discoveredMetadataValidators,
            ShortLivedPathAliasCache aliasCache,
            AppStateStoreRegistry stateStoreRegistry
    ) {
        this.config = config;
        this.aliasCache = aliasCache;
        this.stateStoreRegistry = stateStoreRegistry;
        if (discoveredRepositories != null) {
            for (DavRepository repo : discoveredRepositories) {
                byNameOrAlias.put(repo.backendName().toLowerCase(Locale.ROOT), repo);
                for (String alias : repo.aliases()) {
                    byNameOrAlias.put(alias.toLowerCase(Locale.ROOT), repo);
                }
            }
        }
        if (discoveredVisibilityPolicies != null) {
            visibilityPolicies.addAll(discoveredVisibilityPolicies);
        }
        if (discoveredWritePolicies != null) {
            writePolicies.addAll(discoveredWritePolicies);
        }
        if (discoveredNamingRules != null) {
            namingRules.addAll(discoveredNamingRules);
        }
        if (discoveredMetadataEnrichers != null) {
            metadataEnrichers.addAll(discoveredMetadataEnrichers);
        }
        if (discoveredMetadataValidators != null) {
            for (DocumentMetadataValidator validator : discoveredMetadataValidators) {
                validatorsByBackend.put(validator.backendName().toLowerCase(Locale.ROOT), validator);
            }
        }
        LOG.info("RepositoryRegistry discovered backends={}, visibilityPolicies={}, writePolicies={}, namingRules={}, metadataEnrichers={}, metadataValidators={}",
                byNameOrAlias.keySet(), visibilityPolicies.size(), writePolicies.size(),
                namingRules.size(), metadataEnrichers.size(), validatorsByBackend.keySet());
    }

    /**
     * Returns the configured active repository wrapped with {@link FilteringDavRepository}.
     */
    public FilteringDavRepository active() {
        String key = config.backend() == null ? "memory" : config.backend().trim().toLowerCase(Locale.ROOT);
        DavRepository raw = byNameOrAlias.get(key);
        if (raw == null) {
            throw new IllegalStateException(
                    "Unsupported gateway.backend='" + config.backend() + "'. Discovered backends: " + byNameOrAlias.keySet()
            );
        }
        AppStateStore overlayStore = (stateStoreRegistry != null
                && !"memory".equalsIgnoreCase(raw.backendName())
                && !"filesystem".equalsIgnoreCase(raw.backendName()))
                ? stateStoreRegistry.active()
                : null;
        AppStateStore tempStagingStore = (stateStoreRegistry != null
                && !"memory".equalsIgnoreCase(raw.backendName()))
                ? stateStoreRegistry.active()
                : null;
        ConcurrentHashMap<String, FilteringDavRepository.CachedFolder> folderCache =
                !"memory".equalsIgnoreCase(raw.backendName()) ? sharedFolderCache : null;
        return new FilteringDavRepository(
                raw,
                visibilityPolicies,
                writePolicies,
                namingRules,
                metadataEnrichers,
                aliasCache,
                overlayStore,
                tempStagingStore,
                folderCache,
                sharedMemoryTempStaging
        );
    }

    public Optional<DocumentMetadataValidator> activeMetadataValidator() {
        String activeName = active().backendName().toLowerCase(Locale.ROOT);
        return Optional.ofNullable(validatorsByBackend.get(activeName));
    }
}
