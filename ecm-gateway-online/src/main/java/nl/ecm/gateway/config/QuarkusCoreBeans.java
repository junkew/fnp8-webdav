package nl.ecm.gateway.config;

import java.util.List;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Disposes;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.Produces;
import jakarta.enterprise.inject.Typed;
import nl.ecm.gateway.backend.filenet.FNClient;
import nl.ecm.gateway.backend.filenet.FileNetAclAdapter;
import nl.ecm.gateway.backend.filenet.FileNetCbrOpenSearchSetup;
import nl.ecm.gateway.backend.filenet.FileNetCpeMetadataValidator;
import nl.ecm.gateway.backend.filenet.FileNetDavRepository;
import nl.ecm.gateway.backend.filenet.FileNetExecutionBridge;
import nl.ecm.gateway.backend.filenet.FileNetNodeMapper;
import nl.ecm.gateway.backend.filenet.FileNetSearchAdapter;
import nl.ecm.gateway.backend.filenet.FileNetVersionOperations;
import nl.ecm.gateway.backend.filesystem.LocalFileSystemDavRepository;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.convention.BuiltInFileNamingConventionRule;
import nl.ecm.gateway.core.convention.BuiltInFolderNamingConventionRule;
import nl.ecm.gateway.core.convention.ParentFolderMetadataEnricher;
import nl.ecm.gateway.core.convention.ShortLivedPathAliasCache;
import nl.ecm.gateway.core.lock.DelegatingLockManager;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
import nl.ecm.gateway.core.lock.PostgresLockManager;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DocumentMetadataValidator;
import nl.ecm.gateway.core.port.MetadataEnricher;
import nl.ecm.gateway.core.port.NamingConventionRule;
import nl.ecm.gateway.core.port.NodeSearchPort;
import nl.ecm.gateway.core.port.NodeVisibilityPolicy;
import nl.ecm.gateway.core.port.NodeWritePolicy;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.service.GatewaySearchService;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.core.state.FileSystemAppStateStore;
import nl.ecm.gateway.core.state.PostgresAppStateStore;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;
import nl.ecm.gateway.core.upload.FileSystemChunkedUploadStore;
import nl.ecm.gateway.core.visibility.FolderAttributeWritePolicy;
import nl.ecm.gateway.core.visibility.HiddenContainerPropertyPolicy;
import nl.ecm.gateway.core.visibility.HiddenPathVisibilityPolicy;
import nl.ecm.gateway.core.visibility.OsJunkVisibilityPolicy;
import nl.ecm.gateway.core.visibility.RootSmartFolderGuidePolicy;
import nl.ecm.gateway.core.visibility.WindowsDesktopIniPolicy;

/**
 * Quarkus CDI composition root wiring all framework-agnostic plain-Java beans from
 * {@code ecm-gateway-core}.
 *
 * <p>Because {@code ecm-gateway-core} contains zero Quarkus, SmallRye, or CDI annotations, a future
 * Spring Boot runtime only replaces this single class with a standard {@code @Configuration} +
 * {@code @Bean} wiring class.
 */
@ApplicationScoped
public class QuarkusCoreBeans {

    // --- Execution, State & Locking ---

    @Produces
    @ApplicationScoped
    public VirtualThreadExecutor virtualThreadExecutor(GatewayConfig config) {
        return new VirtualThreadExecutor(config);
    }

    void disposeVirtualThreadExecutor(@Disposes VirtualThreadExecutor executor) {
        executor.shutdown();
    }

    @Produces
    @ApplicationScoped
    public PostgresDataSourceProvider postgresDataSourceProvider(GatewayConfig config) {
        return new PostgresDataSourceProvider(config);
    }

    void disposePostgresDataSourceProvider(@Disposes PostgresDataSourceProvider provider) {
        provider.closeQuietly();
    }

    @Produces
    @ApplicationScoped
    public FileSystemAppStateStore fileSystemAppStateStore(GatewayConfig config) {
        return new FileSystemAppStateStore(config);
    }

    @Produces
    @ApplicationScoped
    public PostgresAppStateStore postgresAppStateStore(PostgresDataSourceProvider dataSourceProvider) {
        return new PostgresAppStateStore(dataSourceProvider);
    }

    @Produces
    @ApplicationScoped
    public AppStateStoreRegistry appStateStoreRegistry(GatewayConfig config, Instance<AppStateStore> stores) {
        return new AppStateStoreRegistry(config, stores.stream().toList());
    }

    @Produces
    @ApplicationScoped
    public EffectivePermissionEvaluator effectivePermissionEvaluator(AppStateStoreRegistry stateRegistry) {
        return new EffectivePermissionEvaluator(stateRegistry);
    }

    @Produces
    @ApplicationScoped
    @Typed(InMemoryLockManager.class)
    public InMemoryLockManager inMemoryLockManager() {
        return new InMemoryLockManager();
    }

    @Produces
    @ApplicationScoped
    @Typed(PostgresLockManager.class)
    public PostgresLockManager postgresLockManager(PostgresDataSourceProvider dataSourceProvider) {
        return new PostgresLockManager(dataSourceProvider);
    }

    @Produces
    @ApplicationScoped
    public DelegatingLockManager delegatingLockManager(
            GatewayConfig config,
            PostgresDataSourceProvider postgresProvider,
            InMemoryLockManager inMemoryLockManager,
            PostgresLockManager postgresLockManager
    ) {
        return new DelegatingLockManager(config, postgresProvider, inMemoryLockManager, postgresLockManager);
    }

    @Produces
    @ApplicationScoped
    public FileSystemChunkedUploadStore fileSystemChunkedUploadStore(GatewayConfig config) {
        return new FileSystemChunkedUploadStore(config);
    }

    // --- Repositories & FileNet P8 Backend ---

    @Produces
    @ApplicationScoped
    public InMemoryDavRepository inMemoryDavRepository(GatewayConfig config) {
        return new InMemoryDavRepository(config);
    }

    @Produces
    @ApplicationScoped
    public LocalFileSystemDavRepository localFileSystemDavRepository(GatewayConfig config) {
        return new LocalFileSystemDavRepository(config);
    }

    @Produces
    @ApplicationScoped
    public FNClient fnClient(GatewayConfig config) {
        return new FNClient(config);
    }

    @Produces
    @ApplicationScoped
    public FileNetExecutionBridge fileNetExecutionBridge(FNClient fnClient) {
        return new FileNetExecutionBridge(fnClient);
    }

    @Produces
    @ApplicationScoped
    public FileNetNodeMapper fileNetNodeMapper() {
        return new FileNetNodeMapper();
    }

    @Produces
    @ApplicationScoped
    public FileNetVersionOperations fileNetVersionOperations(FileNetNodeMapper mapper) {
        return new FileNetVersionOperations(mapper);
    }

    @Produces
    @ApplicationScoped
    public FileNetDavRepository fileNetDavRepository(
            GatewayConfig config,
            FNClient fnClient,
            FileNetNodeMapper mapper,
            FileNetVersionOperations versions
    ) {
        return new FileNetDavRepository(config, fnClient, mapper, versions);
    }

    @Produces
    @ApplicationScoped
    public FileNetAclAdapter fileNetAclAdapter(FNClient fnClient, FileNetDavRepository fileNetRepo) {
        return new FileNetAclAdapter(fnClient, fileNetRepo);
    }

    @Produces
    @ApplicationScoped
    public FileNetCbrOpenSearchSetup fileNetCbrOpenSearchSetup(FNClient fnClient, GatewayConfig config) {
        return new FileNetCbrOpenSearchSetup(fnClient, config);
    }

    @Produces
    @ApplicationScoped
    public FileNetCpeMetadataValidator fileNetCpeMetadataValidator(
            FNClient fnClient,
            FileNetDavRepository fileNetRepo,
            FileNetNodeMapper mapper
    ) {
        return new FileNetCpeMetadataValidator(fnClient, fileNetRepo, mapper);
    }

    @Produces
    @ApplicationScoped
    public FileNetSearchAdapter fileNetSearchAdapter(
            GatewayConfig config,
            FNClient fnClient,
            FileNetNodeMapper mapper
    ) {
        return new FileNetSearchAdapter(config, fnClient, mapper);
    }

    // --- Conventions, Policies & Registries ---

    @Produces
    @ApplicationScoped
    public ShortLivedPathAliasCache shortLivedPathAliasCache(PostgresDataSourceProvider postgresProvider) {
        return new ShortLivedPathAliasCache(postgresProvider);
    }

    @Produces
    @ApplicationScoped
    public BuiltInFileNamingConventionRule builtInFileNamingConventionRule() {
        return new BuiltInFileNamingConventionRule();
    }

    @Produces
    @ApplicationScoped
    public BuiltInFolderNamingConventionRule builtInFolderNamingConventionRule() {
        return new BuiltInFolderNamingConventionRule();
    }

    @Produces
    @ApplicationScoped
    public ParentFolderMetadataEnricher parentFolderMetadataEnricher() {
        return new ParentFolderMetadataEnricher();
    }

    @Produces
    @ApplicationScoped
    public FolderAttributeWritePolicy folderAttributeWritePolicy() {
        return new FolderAttributeWritePolicy();
    }

    @Produces
    @ApplicationScoped
    public HiddenContainerPropertyPolicy hiddenContainerPropertyPolicy(GatewayConfig config) {
        return new HiddenContainerPropertyPolicy(config);
    }

    @Produces
    @ApplicationScoped
    public HiddenPathVisibilityPolicy hiddenPathVisibilityPolicy(GatewayConfig config) {
        return new HiddenPathVisibilityPolicy(config);
    }

    @Produces
    @ApplicationScoped
    public OsJunkVisibilityPolicy osJunkVisibilityPolicy(GatewayConfig config) {
        return new OsJunkVisibilityPolicy(config);
    }

    @Produces
    @ApplicationScoped
    public RootSmartFolderGuidePolicy rootSmartFolderGuidePolicy() {
        return new RootSmartFolderGuidePolicy();
    }

    @Produces
    @ApplicationScoped
    public WindowsDesktopIniPolicy windowsDesktopIniPolicy() {
        return new WindowsDesktopIniPolicy();
    }

    @Produces
    @ApplicationScoped
    public RepositoryRegistry repositoryRegistry(
            GatewayConfig config,
            Instance<DavRepository> repositories,
            Instance<NodeVisibilityPolicy> visibilityPolicies,
            Instance<NodeWritePolicy> writePolicies,
            Instance<NamingConventionRule> namingRules,
            Instance<MetadataEnricher> metadataEnrichers,
            Instance<DocumentMetadataValidator> metadataValidators,
            ShortLivedPathAliasCache aliasCache,
            AppStateStoreRegistry stateStoreRegistry
    ) {
        return new RepositoryRegistry(
                config,
                toList(repositories),
                toList(visibilityPolicies),
                toList(writePolicies),
                toList(namingRules),
                toList(metadataEnrichers),
                toList(metadataValidators),
                aliasCache,
                stateStoreRegistry
        );
    }

    @Produces
    @ApplicationScoped
    public GatewaySearchService gatewaySearchService(
            RepositoryRegistry repositoryRegistry,
            Instance<NodeSearchPort> nativeSearchPorts,
            EffectivePermissionEvaluator permissionEvaluator,
            GatewayConfig config
    ) {
        return new GatewaySearchService(repositoryRegistry, toList(nativeSearchPorts), permissionEvaluator, config);
    }

    private static <T> List<T> toList(Instance<T> instance) {
        return instance.stream().toList();
    }
}
