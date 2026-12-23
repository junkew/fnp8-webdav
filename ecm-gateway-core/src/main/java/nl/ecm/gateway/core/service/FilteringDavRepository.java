package nl.ecm.gateway.core.service;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import nl.ecm.gateway.core.convention.OfficeTempFileClassifier;
import nl.ecm.gateway.core.convention.ShortLivedPathAliasCache;
import nl.ecm.gateway.core.convention.WindowsNameValidator;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DavVersionRepository;
import nl.ecm.gateway.core.port.MetadataEnricher;
import nl.ecm.gateway.core.port.NamingConventionRule;
import nl.ecm.gateway.core.port.NodeVisibilityPolicy;
import nl.ecm.gateway.core.port.NodeWritePolicy;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.StagedTempFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Decorator Pattern around any {@link DavRepository} that enforces all CDI
 * {@link NodeVisibilityPolicy}, {@link NodeWritePolicy}, {@link NamingConventionRule}, and
 * {@link MetadataEnricher} beans uniformly across both WebDAV and WOPI.
 */
public final class FilteringDavRepository implements DavRepository, DavVersionRepository {

    private static final Logger LOG = LoggerFactory.getLogger(FilteringDavRepository.class);
    private static final long FOLDER_CACHE_TTL_MS = 5_000L;
    private static final int MAX_FOLDER_CACHE_ENTRIES = 512;

    public record PutOutcome(DavDocument document, boolean created) {
    }

    public record CachedFolder(DavCollection collection, long expiresAtMillis) {
    }

    private final DavRepository delegate;
    private final List<NodeVisibilityPolicy> visibilityPolicies;
    private final List<NodeWritePolicy> writePolicies;
    private final List<NamingConventionRule> namingRules;
    private final List<MetadataEnricher> metadataEnrichers;
    private final ShortLivedPathAliasCache aliasCache;
    private final AppStateStore metadataOverlayStore;
    private final AppStateStore tempStagingStore;
    private final ConcurrentHashMap<String, CachedFolder> folderCache;
    private final ConcurrentHashMap<String, StagedTempFile> fallbackTempStaging;

    public FilteringDavRepository(DavRepository delegate, List<NodeVisibilityPolicy> visibilityPolicies) {
        this(delegate, visibilityPolicies, List.of(), List.of(), List.of(), null, null);
    }

    public FilteringDavRepository(
            DavRepository delegate,
            List<NodeVisibilityPolicy> visibilityPolicies,
            List<NodeWritePolicy> writePolicies
    ) {
        this(delegate, visibilityPolicies, writePolicies, List.of(), List.of(), null, null);
    }

    public FilteringDavRepository(
            DavRepository delegate,
            List<NodeVisibilityPolicy> visibilityPolicies,
            List<NodeWritePolicy> writePolicies,
            List<NamingConventionRule> namingRules,
            List<MetadataEnricher> metadataEnrichers,
            ShortLivedPathAliasCache aliasCache
    ) {
        this(delegate, visibilityPolicies, writePolicies, namingRules, metadataEnrichers, aliasCache, null);
    }

    public FilteringDavRepository(
            DavRepository delegate,
            List<NodeVisibilityPolicy> visibilityPolicies,
            List<NodeWritePolicy> writePolicies,
            List<NamingConventionRule> namingRules,
            List<MetadataEnricher> metadataEnrichers,
            ShortLivedPathAliasCache aliasCache,
            AppStateStore metadataOverlayStore
    ) {
        this(delegate, visibilityPolicies, writePolicies, namingRules, metadataEnrichers, aliasCache, metadataOverlayStore, null);
    }

    public FilteringDavRepository(
            DavRepository delegate,
            List<NodeVisibilityPolicy> visibilityPolicies,
            List<NodeWritePolicy> writePolicies,
            List<NamingConventionRule> namingRules,
            List<MetadataEnricher> metadataEnrichers,
            ShortLivedPathAliasCache aliasCache,
            AppStateStore metadataOverlayStore,
            ConcurrentHashMap<String, CachedFolder> sharedFolderCache
    ) {
        this(delegate, visibilityPolicies, writePolicies, namingRules, metadataEnrichers,
                aliasCache, metadataOverlayStore, metadataOverlayStore, sharedFolderCache, new ConcurrentHashMap<>());
    }

    public FilteringDavRepository(
            DavRepository delegate,
            List<NodeVisibilityPolicy> visibilityPolicies,
            List<NodeWritePolicy> writePolicies,
            List<NamingConventionRule> namingRules,
            List<MetadataEnricher> metadataEnrichers,
            ShortLivedPathAliasCache aliasCache,
            AppStateStore metadataOverlayStore,
            AppStateStore tempStagingStore,
            ConcurrentHashMap<String, CachedFolder> sharedFolderCache,
            ConcurrentHashMap<String, StagedTempFile> sharedFallbackTempStaging
    ) {
        this.delegate = delegate;
        this.visibilityPolicies = List.copyOf(visibilityPolicies);
        this.writePolicies = List.copyOf(writePolicies);
        this.namingRules = List.copyOf(namingRules);
        this.metadataEnrichers = List.copyOf(metadataEnrichers);
        this.aliasCache = aliasCache;
        this.metadataOverlayStore = metadataOverlayStore;
        this.tempStagingStore = tempStagingStore;
        this.folderCache = sharedFolderCache;
        this.fallbackTempStaging = sharedFallbackTempStaging != null
                ? sharedFallbackTempStaging : new ConcurrentHashMap<>();
    }

    public DavRepository unwrap() {
        return delegate;
    }

    public Optional<NamingConventionRule.ConventionMatch> matchFolderConvention(DavPath parentPath, String rawFolderName) {
        for (NamingConventionRule rule : namingRules) {
            Optional<NamingConventionRule.ConventionMatch> match = rule.matchFolderName(parentPath, rawFolderName);
            if (match.isPresent()) {
                return match;
            }
        }
        return Optional.empty();
    }

    public Optional<NamingConventionRule.ConventionMatch> matchFileConvention(DavPath parentPath, String rawFileName) {
        for (NamingConventionRule rule : namingRules) {
            Optional<NamingConventionRule.ConventionMatch> match = rule.matchFileName(parentPath, rawFileName);
            if (match.isPresent()) {
                return match;
            }
        }
        return Optional.empty();
    }

    @Override
    public String backendName() {
        return delegate.backendName();
    }

    @Override
    public Set<String> aliases() {
        return delegate.aliases();
    }

    @Override
    public boolean isReadOnly() {
        return delegate.isReadOnly();
    }

    @Override
    public VersioningPolicy versioningPolicy() {
        return delegate.versioningPolicy();
    }

    @Override
    public Optional<DavNode> find(GatewayPrincipal principal, DavPath path) {
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(path) && isPathVisible(principal, path)) {
            Optional<StagedTempFile> staged = findOwnedStagedTemp(principal, path);
            if (staged.isPresent()) {
                return Optional.of(staged.get().toDavDocument());
            }
        }
        if (isVirtualInfoFile(path)) {
            Optional<DavNode> parent = findVisibleCollection(principal, path.parent());
            if (parent.isPresent() && parent.get() instanceof DavCollection folder) {
                for (NodeWritePolicy policy : writePolicies) {
                    if (policy.isVirtualInfoFile(path)) {
                        Optional<DavDocument> virtualDoc = policy.synthesizeVirtualInfoFile(principal, folder);
                        if (virtualDoc.isPresent() && virtualDoc.get().path().name().equalsIgnoreCase(path.name())) {
                            return Optional.of(withAliasPath(virtualDoc.get(), path));
                        }
                    }
                }
            }
        }
        if (!isPathVisible(principal, path)) {
            return Optional.empty();
        }
        Optional<DavNode> direct = delegate.find(principal, path)
                .map(this::mergeOverlay)
                .filter(node -> isNodeVisible(principal, node));
        if (direct.isPresent()) {
            return direct;
        }
        Optional<DavPath> activeAlias = resolveAlias(path);
        if (activeAlias.isPresent() && isPathVisible(principal, activeAlias.get())) {
            return delegate.find(principal, activeAlias.get())
                    .map(this::mergeOverlay)
                    .filter(node -> isNodeVisible(principal, node))
                    .map(node -> withAliasPath(node, path));
        }
        Optional<DavPath> conventionFallback = resolveConventionPath(path, true);
        if (conventionFallback.isPresent() && isPathVisible(principal, conventionFallback.get())) {
            return delegate.find(principal, conventionFallback.get())
                    .map(this::mergeOverlay)
                    .filter(node -> isNodeVisible(principal, node))
                    .map(node -> asDeletableGhostNode(node, path));
        }
        return Optional.empty();
    }

    @Override
    public List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath) {
        Optional<DavPath> activeAlias = resolveAlias(collectionPath);
        Optional<DavPath> conventionFallback = activeAlias.isPresent()
                ? Optional.empty()
                : resolveConventionPath(collectionPath, false);

        DavPath effectivePath = activeAlias.or(() -> conventionFallback).orElse(collectionPath);
        if (!isPathVisible(principal, effectivePath)) {
            throw DavException.notFound("Collection not found: " + collectionPath);
        }
        Optional<DavNode> parentNode = delegate.find(principal, effectivePath)
                .map(this::mergeOverlay)
                .filter(node -> isNodeVisible(principal, node));
        if (parentNode.isEmpty()) {
            throw DavException.notFound("Collection not found: " + collectionPath);
        }

        // Stale ghost '@...' folder in Windows Explorer cache (outside the short active rename window):
        // report empty so Explorer can cleanly DELETE the ghost entry without stumbling over read-only
        // _INFO_*.txt files or attempting to delete real documents inside the canonical folder.
        if (conventionFallback.isPresent() && delegate.find(principal, collectionPath).isEmpty()) {
            LOG.debug("Serving empty listing for stale ghost convention folder '{}' (canonical '{}' preserved)",
                    collectionPath.value(), effectivePath.value());
            return List.of();
        }

        List<DavNode> visible = new ArrayList<>();
        for (DavNode child : delegate.listChildren(principal, effectivePath)) {
            DavNode enriched = mergeOverlay(child);
            if (isNodeVisible(principal, enriched)) {
                visible.add(enriched);
            }
        }

        if (parentNode.get() instanceof DavCollection folder) {
            for (NodeWritePolicy policy : writePolicies) {
                if (!policy.includeInDirectoryListing()) {
                    continue;
                }
                Optional<DavDocument> virtualDoc = policy.synthesizeVirtualInfoFile(principal, folder);
                if (virtualDoc.isPresent()) {
                    DavDocument info = virtualDoc.get();
                    boolean alreadyExists = visible.stream()
                            .anyMatch(n -> n.path().name().equalsIgnoreCase(info.displayName()));
                    if (!alreadyExists) {
                        visible.add(0, info);
                    }
                }
            }
        }
        if (!effectivePath.equals(collectionPath)) {
            List<DavNode> rebased = new ArrayList<>(visible.size());
            for (DavNode child : visible) {
                rebased.add(withAliasPath(child, collectionPath.resolve(child.path().name())));
            }
            return List.copyOf(rebased);
        }
        return List.copyOf(visible);
    }

    @Override
    public DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath) {
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(documentPath) && isPathVisible(principal, documentPath)) {
            Optional<StagedTempFile> staged = findOwnedStagedTemp(principal, documentPath);
            if (staged.isPresent()) {
                StagedTempFile f = staged.get();
                return new DavContentStream(
                        new ByteArrayInputStream(f.content()),
                        f.contentType(),
                        f.contentLength(),
                        f.etag(),
                        f.updatedAt()
                );
            }
        }
        if (isVirtualInfoFile(documentPath)) {
            Optional<DavNode> parent = findVisibleCollection(principal, documentPath.parent());
            if (parent.isPresent() && parent.get() instanceof DavCollection folder) {
                for (NodeWritePolicy policy : writePolicies) {
                    if (policy.isVirtualInfoFile(documentPath)) {
                        DavPath canonicalVirtualPath = folder.path().resolve(documentPath.name());
                        Optional<DavContentStream> stream = policy.openVirtualInfoFile(principal, folder, canonicalVirtualPath);
                        if (stream.isPresent()) {
                            return stream.get();
                        }
                    }
                }
            }
        }
        DavPath effectivePath = resolveEffectivePath(documentPath, true).orElse(documentPath);
        if (!isPathVisible(principal, effectivePath)) {
            throw DavException.notFound("Document not found: " + documentPath);
        }
        return delegate.openContent(principal, effectivePath);
    }

    @Override
    public DavDocument putDocument(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType,
            String heldLockToken
    ) {
        return putDocumentWithOutcome(
                principal, documentPath, content, contentLength, contentType, heldLockToken, false
        ).document();
    }

    public PutOutcome putDocumentWithOutcome(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType,
            String heldLockToken,
            boolean knownExisting
    ) {
        if (isSilentJunkPath(documentPath)) {
            Instant now = Instant.now();
            DavDocument ignored = new DavDocument(
                    documentPath, "ignored", documentPath.name(), "application/octet-stream",
                    0L, now, now, "\"ignored\"", "0.0", false, Map.of()
            );
            return new PutOutcome(ignored, !knownExisting);
        }
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(documentPath)
                && contentLength >= 0
                && contentLength <= StagedTempFile.MAX_STAGED_BYTES) {
            if (isReadOnly()) {
                throw DavException.forbidden("Cannot write temp file on read-only backend");
            }
            if (!isPathVisible(principal, documentPath)) {
                throw DavException.forbidden("Access denied to hidden path: " + documentPath);
            }
            Optional<StagedTempFile> existing = findOwnedStagedTemp(principal, documentPath);
            byte[] bytes;
            try {
                bytes = readBoundedBytes(content, StagedTempFile.MAX_STAGED_BYTES);
            } catch (IOException e) {
                throw DavException.internalError("Failed reading Office temp file stream", e);
            }
            Instant now = Instant.now();
            StagedTempFile staged = new StagedTempFile(
                    documentPath.value(),
                    principal != null ? principal.userId() : "",
                    contentType != null && !contentType.isBlank()
                            ? contentType
                            : MimeTypeResolver.resolve(null, documentPath.name()),
                    bytes,
                    null,
                    null,
                    existing.map(StagedTempFile::createdAt).orElse(now),
                    now,
                    now.plusSeconds(StagedTempFile.DEFAULT_TTL_SECONDS)
            );
            saveStagedTemp(staged);
            boolean created = !knownExisting && existing.isEmpty();
            LOG.debug("Staged Office {} file '{}' ({} bytes, created={}, backend untouched)",
                    OfficeTempFileClassifier.isOfficeLockFile(documentPath) ? "lock" : "safe-save temp",
                    documentPath.value(), bytes.length, created);
            return new PutOutcome(staged.toDavDocument(), created);
        }
        if (!isPathVisible(principal, documentPath)) {
            throw DavException.forbidden("Access denied to hidden path: " + documentPath);
        }
        if (isVirtualInfoFile(documentPath)) {
            throw DavException.forbidden(
                    "'" + documentPath.name() + "' is een automatisch gegenereerd alleen-lezen uitlegbestand.",
                    "folder-write-restricted"
            );
        }
        if (!documentPath.isRoot()) {
            WindowsNameValidator.validateSegment(documentPath.name(), false);
        }

        DavPath effectiveParent = documentPath.isRoot()
                ? DavPath.ROOT
                : resolveEffectivePath(documentPath.parent(), false).orElse(documentPath.parent());

        Optional<NamingConventionRule.ConventionMatch> fileMatch = documentPath.isRoot()
                ? Optional.empty()
                : matchFileConvention(effectiveParent, documentPath.name());
        DavPath targetPath = documentPath.isRoot()
                ? DavPath.ROOT
                : effectiveParent.resolve(fileMatch.map(NamingConventionRule.ConventionMatch::cleanName).orElse(documentPath.name()));

        if (fileMatch.isPresent()) {
            WindowsNameValidator.validateSegment(targetPath.name(), false);
        }
        if (!isPathVisible(principal, targetPath) || isVirtualInfoFile(targetPath)) {
            throw DavException.forbidden("Access denied to target path: " + targetPath);
        }

        boolean creatingNew = !knownExisting && delegate.find(principal, targetPath).isEmpty();
        if (creatingNew) {
            enforceCreateFile(principal, targetPath, contentType);
        } else {
            enforceOverwritePolicy(principal, targetPath);
        }
        enforceMaxFileSize(principal, targetPath, contentLength);
        DavDocument saved = delegate.putDocument(principal, targetPath, content, contentLength, contentType, heldLockToken);
        if (fileMatch.isPresent()) {
            applyConventionToFile(principal, targetPath, fileMatch.get(), creatingNew);
            registerAlias(documentPath, targetPath);
            LOG.info("Applied file convention on PUT: '{}' -> '{}' ({})",
                    documentPath.value(), targetPath.value(), fileMatch.get().summary());
            DavDocument refreshed = delegate.find(principal, targetPath)
                    .filter(DavDocument.class::isInstance)
                    .map(DavDocument.class::cast)
                    .orElse(saved);
            return new PutOutcome(refreshed, creatingNew);
        }
        if (!documentPath.equals(targetPath)) {
            registerAlias(documentPath, targetPath);
        }
        if (creatingNew) {
            boolean inheritedApplied = applyInheritedMetadata(principal, targetPath, false, Map.of());
            if (inheritedApplied) {
                DavDocument refreshed = delegate.find(principal, targetPath)
                        .filter(DavDocument.class::isInstance)
                        .map(DavDocument.class::cast)
                        .orElse(saved);
                return new PutOutcome(refreshed, true);
            }
        }
        return new PutOutcome(saved, creatingNew);
    }

    @Override
    public DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath) {
        if (!isPathVisible(principal, collectionPath)) {
            throw DavException.forbidden("Cannot create hidden path: " + collectionPath);
        }
        if (!collectionPath.isRoot()) {
            WindowsNameValidator.validateSegment(collectionPath.name(), true);
        }
        DavPath effectiveParent = collectionPath.isRoot()
                ? DavPath.ROOT
                : resolveEffectivePath(collectionPath.parent(), false).orElse(collectionPath.parent());

        Optional<NamingConventionRule.ConventionMatch> match = collectionPath.isRoot()
                ? Optional.empty()
                : matchFolderConvention(effectiveParent, collectionPath.name());

        DavPath targetPath = collectionPath.isRoot()
                ? DavPath.ROOT
                : effectiveParent.resolve(match.map(NamingConventionRule.ConventionMatch::cleanName).orElse(collectionPath.name()));

        if (match.isPresent()) {
            WindowsNameValidator.validateSegment(targetPath.name(), true);
        }
        if (!isPathVisible(principal, targetPath)) {
            throw DavException.forbidden("Cannot create hidden path: " + targetPath);
        }
        enforceCreateFolder(principal, targetPath);

        DavCollection created = delegate.createCollection(principal, targetPath);
        invalidateFolderCache(targetPath);
        boolean metadataUpdated = false;
        if (match.isPresent()) {
            applyConventionToFolder(principal, targetPath, match.get());
            registerAlias(collectionPath, targetPath);
            metadataUpdated = true;
            LOG.info("Applied folder convention on MKCOL: '{}' -> '{}' ({})",
                    collectionPath.value(), targetPath.value(), match.get().summary());
        } else {
            if (!collectionPath.equals(targetPath)) {
                registerAlias(collectionPath, targetPath);
            }
            metadataUpdated = applyInheritedMetadata(principal, targetPath, true, Map.of());
        }
        if (metadataUpdated) {
            DavCollection refreshed = delegate.find(principal, targetPath)
                    .map(this::mergeOverlay)
                    .filter(DavCollection.class::isInstance)
                    .map(DavCollection.class::cast)
                    .orElse(created);
            putFolderCache(principal, targetPath, refreshed);
            return refreshed;
        }
        DavNode merged = mergeOverlay(created);
        if (merged instanceof DavCollection col) {
            putFolderCache(principal, targetPath, col);
            return col;
        }
        return created;
    }

    @Override
    public void delete(GatewayPrincipal principal, DavPath path) {
        if (isSilentJunkPath(path)) {
            return;
        }
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(path)) {
            Optional<StagedTempFile> owned = findOwnedStagedTemp(principal, path);
            if (owned.isPresent()) {
                deleteStagedTemp(path);
                LOG.debug("Cleaned up staged Office temp/lock file '{}' (removed=true, backend untouched)", path.value());
                return;
            }
            if (OfficeTempFileClassifier.isOfficeLockFile(path)) {
                return;
            }
        }
        // Ghost '@...' / smart-convention path left over in Windows Explorer's stale WebClient cache:
        // acknowledge DELETE with 204 No Content WITHOUT touching the real canonical folder/files on
        // the backend so Explorer cleanly removes the ghost item without risking real data loss.
        Optional<DavPath> conventionTarget = resolveConventionPath(path, true);
        if (conventionTarget.isPresent() && delegate.find(principal, path).isEmpty()) {
            removeAlias(path);
            LOG.info("No-op DELETE on ghost convention path '{}' (backend '{}' untouched so Windows Explorer clears its stale cache)",
                    path.value(), conventionTarget.get().value());
            return;
        }
        if (isVirtualInfoFile(path)) {
            throw DavException.forbidden(
                    "'" + path.name() + "' is een automatisch gegenereerd alleen-lezen uitlegbestand en kan niet worden verwijderd.",
                    "folder-write-restricted"
            );
        }
        if (!isPathVisible(principal, path)) {
            throw DavException.notFound("Resource not found: " + path);
        }
        if (delegate.find(principal, path).isPresent()) {
            delegate.delete(principal, path);
            deleteOverlay(path);
            invalidateCanonicalAlias(path);
            invalidateFolderCache(path);
            return;
        }
        Optional<DavPath> activeAlias = resolveAlias(path);
        if (activeAlias.isPresent()) {
            DavPath target = activeAlias.get();
            if (!isPathVisible(principal, target)) {
                throw DavException.notFound("Resource not found: " + path);
            }
            delegate.delete(principal, target);
            deleteOverlay(target);
            invalidateCanonicalAlias(target);
            invalidateFolderCache(target);
            return;
        }
        delegate.delete(principal, path);
        deleteOverlay(path);
        invalidateFolderCache(path);
    }

    @Override
    public void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        DavPath effectiveSource = resolveEffectivePath(source, true).orElse(source);
        if (!isPathVisible(principal, effectiveSource)) {
            throw DavException.notFound("Source not found: " + source);
        }
        DavPath effectiveDestParent = destination.isRoot()
                ? DavPath.ROOT
                : resolveEffectivePath(destination.parent(), false).orElse(destination.parent());
        DavPath effectiveDestination = destination.isRoot()
                ? DavPath.ROOT
                : effectiveDestParent.resolve(destination.name());
        if (!isPathVisible(principal, effectiveDestination)) {
            throw DavException.forbidden("Destination path is hidden: " + destination);
        }
        if (isVirtualInfoFile(effectiveDestination)) {
            throw DavException.forbidden(
                    "Kan niet overschrijven: '" + destination.name() + "' is een alleen-lezen mapregels-bestand.",
                    "folder-write-restricted"
            );
        }
        Optional<DavNode> srcNode = delegate.find(principal, effectiveSource);
        boolean isCollection = false;
        if (srcNode.isPresent()) {
            isCollection = srcNode.get().isCollection();
            if (!effectiveDestination.isRoot()) {
                WindowsNameValidator.validateSegment(effectiveDestination.name(), isCollection);
            }
            if (isCollection) {
                enforceCreateFolder(principal, effectiveDestination);
            } else {
                String contentType = srcNode.get() instanceof DavDocument doc ? doc.contentType() : null;
                enforceCreateFile(principal, effectiveDestination, contentType);
            }
        }
        delegate.copy(principal, effectiveSource, effectiveDestination, overwrite);
        if (!destination.equals(effectiveDestination)) {
            registerAlias(destination, effectiveDestination);
        }
        if (srcNode.isPresent()) {
            applyInheritedMetadata(principal, effectiveDestination, isCollection, Map.of());
        }
    }

    @Override
    public void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        // --- MS Office / LibreOffice Safe-Save Atomic-Replace Interception ---
        // 1. Virtual backup step: MOVE /real.docx -> /6764208E.tmp
        //    Preserve /real.docx untouched in FileNet so VersionSeries, GUID & metadata survive!
        if (!OfficeTempFileClassifier.isOfficeTempOrLockFile(source)
                && OfficeTempFileClassifier.isOfficeSafeSaveTempFile(destination)) {
            if (isReadOnly()) {
                throw DavException.forbidden("Cannot perform Safe-Save on read-only backend");
            }
            DavPath effectiveSrc = resolveEffectivePath(source, true).orElse(source);
            Optional<DavNode> srcNode = delegate.find(principal, effectiveSrc);
            if (srcNode.isPresent() && !srcNode.get().isCollection() && isPathVisible(principal, effectiveSrc)) {
                Instant now = Instant.now();
                saveStagedTemp(new StagedTempFile(
                        destination.value(),
                        principal != null ? principal.userId() : "",
                        "application/octet-stream",
                        new byte[0],
                        effectiveSrc.value(),
                        null,
                        now,
                        now,
                        now.plusSeconds(StagedTempFile.DEFAULT_TTL_SECONDS)
                ));
                LOG.info("Safe-Save backup intercepted: '{}' -> virtual backup '{}' (ECM document preserved untouched)",
                        effectiveSrc.value(), destination.value());
                return;
            }
        }

        // 2. Staged temp source: MOVE /5C9D8481.tmp -> /real.docx (or rollback / temp-to-temp)
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(source)) {
            Optional<StagedTempFile> stagedOpt = findOwnedStagedTemp(principal, source);
            if (stagedOpt.isPresent()) {
                StagedTempFile staged = stagedOpt.get();
                DavPath effectiveDestParent = destination.isRoot()
                        ? DavPath.ROOT
                        : resolveEffectivePath(destination.parent(), false).orElse(destination.parent());
                DavPath normalizedDest = destination.isRoot()
                        ? DavPath.ROOT
                        : effectiveDestParent.resolve(destination.name());

                // 2a. Rollback of a virtual backup: MOVE /6764208E.tmp -> /real.docx
                if (staged.isVirtualBackup()) {
                    deleteStagedTemp(source);
                    LOG.info("Safe-Save rollback intercepted: discarded virtual backup '{}' (original '{}' intact)",
                            source.value(), normalizedDest.value());
                    return;
                }

                // 2b. Temp-to-temp rename: keep inside staging store
                if (OfficeTempFileClassifier.isOfficeTempOrLockFile(normalizedDest)) {
                    Instant now = Instant.now();
                    saveStagedTemp(new StagedTempFile(
                            normalizedDest.value(),
                            staged.ownerUser(),
                            staged.contentType(),
                            staged.content(),
                            null,
                            null,
                            staged.createdAt(),
                            now,
                            now.plusSeconds(StagedTempFile.DEFAULT_TTL_SECONDS)
                    ));
                    deleteStagedTemp(source);
                    return;
                }

                // 2c. Atomic Safe-Save commit: MOVE /5C9D8481.tmp -> /real.docx
                //     Write as a true new version on the existing ECM document (preserves VersionSeries & metadata!)
                if (isReadOnly()) {
                    throw DavException.forbidden("Cannot commit Safe-Save on read-only backend");
                }
                if (!isPathVisible(principal, normalizedDest) || isVirtualInfoFile(normalizedDest)) {
                    throw DavException.forbidden("Destination path is hidden or read-only: " + destination);
                }
                if (!normalizedDest.isRoot()) {
                    WindowsNameValidator.validateSegment(normalizedDest.name(), false);
                }
                Optional<NamingConventionRule.ConventionMatch> fileMatch = normalizedDest.isRoot()
                        ? Optional.empty()
                        : matchFileConvention(effectiveDestParent, normalizedDest.name());
                DavPath targetDest = fileMatch.isPresent()
                        ? effectiveDestParent.resolve(fileMatch.get().cleanName())
                        : normalizedDest;
                boolean creatingNew = delegate.find(principal, targetDest).isEmpty();
                // MS Office sends Overwrite: F after its virtual backup step because it believes the original was moved away
                if (!creatingNew && !overwrite && !OfficeTempFileClassifier.isOfficeSafeSaveTempFile(source)) {
                    throw DavException.preconditionFailed("Destination already exists and Overwrite is F: " + destination, null);
                }
                String mime = MimeTypeResolver.resolve(null, targetDest.name());
                if (creatingNew) {
                    enforceCreateFile(principal, targetDest, mime);
                } else {
                    enforceOverwritePolicy(principal, targetDest);
                }
                enforceMaxFileSize(principal, targetDest, staged.contentLength());
                delegate.putDocument(
                        principal,
                        targetDest,
                        new ByteArrayInputStream(staged.content()),
                        staged.contentLength(),
                        mime,
                        null
                );
                deleteStagedTemp(source);
                invalidateFolderCache(targetDest);
                if (fileMatch.isPresent()) {
                    applyConventionToFile(principal, targetDest, fileMatch.get(), creatingNew);
                    registerAlias(destination, targetDest);
                } else if (creatingNew) {
                    applyInheritedMetadata(principal, targetDest, false, Map.of());
                }
                LOG.info("Safe-Save committed: '{}' -> '{}' ({} bytes, {} — ECM VersionSeries preserved)",
                        source.value(), targetDest.value(), staged.contentLength(),
                        creatingNew ? "created new document" : "checked in new version");
                return;
            }
        }

        DavPath effectiveSource = resolveEffectivePath(source, true).orElse(source);
        if (!isPathVisible(principal, effectiveSource)) {
            throw DavException.notFound("Source not found: " + source);
        }
        DavPath effectiveDestParent = destination.isRoot()
                ? DavPath.ROOT
                : resolveEffectivePath(destination.parent(), false).orElse(destination.parent());
        DavPath normalizedDest = destination.isRoot()
                ? DavPath.ROOT
                : effectiveDestParent.resolve(destination.name());
        if (!isPathVisible(principal, normalizedDest)) {
            throw DavException.forbidden("Destination path is hidden: " + destination);
        }
        if (isVirtualInfoFile(effectiveSource) || isVirtualInfoFile(normalizedDest)) {
            throw DavException.forbidden(
                    "Het alleen-lezen mapregels-bestand kan niet worden verplaatst of hernoemd.",
                    "folder-write-restricted"
            );
        }

        Optional<DavNode> srcNode = delegate.find(principal, effectiveSource);
        DavPath targetDest = normalizedDest;
        Optional<NamingConventionRule.ConventionMatch> folderMatch = Optional.empty();
        Optional<NamingConventionRule.ConventionMatch> fileMatch = Optional.empty();

        if (srcNode.isPresent()) {
            boolean isCollection = srcNode.get().isCollection();
            if (!normalizedDest.isRoot()) {
                WindowsNameValidator.validateSegment(normalizedDest.name(), isCollection);
            }
            if (isCollection) {
                folderMatch = normalizedDest.isRoot()
                        ? Optional.empty()
                        : matchFolderConvention(effectiveDestParent, normalizedDest.name());
                if (folderMatch.isPresent()) {
                    targetDest = effectiveDestParent.resolve(folderMatch.get().cleanName());
                    WindowsNameValidator.validateSegment(targetDest.name(), true);
                    if (!isPathVisible(principal, targetDest)) {
                        throw DavException.forbidden("Destination path is hidden: " + targetDest);
                    }
                }
                if (!effectiveSource.parent().equals(targetDest.parent())) {
                    enforceCreateFolder(principal, targetDest);
                }
            } else {
                fileMatch = normalizedDest.isRoot()
                        ? Optional.empty()
                        : matchFileConvention(effectiveDestParent, normalizedDest.name());
                if (fileMatch.isPresent()) {
                    targetDest = effectiveDestParent.resolve(fileMatch.get().cleanName());
                    WindowsNameValidator.validateSegment(targetDest.name(), false);
                    if (!isPathVisible(principal, targetDest) || isVirtualInfoFile(targetDest)) {
                        throw DavException.forbidden("Destination path is hidden: " + targetDest);
                    }
                }
                String contentType = srcNode.get() instanceof DavDocument doc ? doc.contentType() : null;
                enforceCreateFile(principal, targetDest, contentType);
            }
        }

        delegate.move(principal, effectiveSource, targetDest, overwrite);
        invalidateCanonicalAlias(effectiveSource);
        invalidateFolderCache(effectiveSource);
        invalidateFolderCache(targetDest);

        if (folderMatch.isPresent()) {
            applyConventionToFolder(principal, targetDest, folderMatch.get());
            registerAlias(destination, targetDest);
            LOG.info("Applied folder convention on MOVE: '{}' -> '{}' (alias '{}' active) ({})",
                    effectiveSource.value(), targetDest.value(), destination.value(), folderMatch.get().summary());
        } else if (fileMatch.isPresent()) {
            boolean movedAcrossFolders = !effectiveSource.parent().equals(targetDest.parent());
            applyConventionToFile(principal, targetDest, fileMatch.get(), movedAcrossFolders);
            registerAlias(destination, targetDest);
            LOG.info("Applied file convention on MOVE: '{}' -> '{}' (alias '{}' active) ({})",
                    effectiveSource.value(), targetDest.value(), destination.value(), fileMatch.get().summary());
        } else {
            if (!destination.equals(targetDest)) {
                registerAlias(destination, targetDest);
            }
            if (srcNode.isPresent() && !effectiveSource.parent().equals(targetDest.parent())) {
                applyInheritedMetadata(principal, targetDest, srcNode.get().isCollection(), Map.of());
            }
        }
    }

    @Override
    public Map<DavPropertyName, Integer> updateProperties(
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    ) {
        if (OfficeTempFileClassifier.isOfficeTempOrLockFile(path) && findOwnedStagedTemp(principal, path).isPresent()) {
            Map<DavPropertyName, Integer> ok = new LinkedHashMap<>();
            for (DavPropertyUpdate u : updates) {
                ok.put(u.name(), 200);
            }
            return ok;
        }
        if (isVirtualInfoFile(path)) {
            // If Windows Explorer cached a virtual _INFO_ file inside a ghost '@...' folder and tries
            // to clear its READONLY Win32 attribute during DELETE, succeed as a no-op so cleanup works.
            if (resolveConventionPath(path.parent(), false).isPresent()
                    && delegate.find(principal, path.parent()).isEmpty()) {
                Map<DavPropertyName, Integer> ok = new LinkedHashMap<>();
                for (DavPropertyUpdate u : updates) {
                    ok.put(u.name(), 200);
                }
                return ok;
            }
            throw DavException.forbidden(
                    "Eigenschappen van het alleen-lezen mapregels-bestand kunnen niet worden gewijzigd.",
                    "folder-write-restricted"
            );
        }
        DavPath effectivePath = resolveEffectivePath(path, true).orElse(path);
        if (!isPathVisible(principal, effectivePath)) {
            throw DavException.notFound("Resource not found: " + path);
        }
        persistOverlayUpdates(effectivePath, updates);
        invalidateFolderCache(effectivePath);
        return delegate.updateProperties(principal, effectivePath, updates);
    }

    public boolean supportsVersioning() {
        return delegate instanceof DavVersionRepository;
    }

    @Override
    public DavDocument checkout(GatewayPrincipal principal, DavPath documentPath) {
        DavPath effective = resolveVisibleVersionTarget(principal, documentPath, true);
        return requireVersionDelegate().checkout(principal, effective);
    }

    @Override
    public DavDocument updateReservationContent(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    ) {
        DavPath effective = resolveVisibleVersionTarget(principal, documentPath, true);
        enforceOverwritePolicy(principal, effective);
        enforceMaxFileSize(principal, effective, contentLength);
        return requireVersionDelegate().updateReservationContent(principal, effective, content, contentLength, contentType);
    }

    @Override
    public DavDocument checkin(GatewayPrincipal principal, DavPath documentPath, boolean majorVersion) {
        DavPath effective = resolveVisibleVersionTarget(principal, documentPath, true);
        return requireVersionDelegate().checkin(principal, effective, majorVersion);
    }

    @Override
    public DavDocument uncheckout(GatewayPrincipal principal, DavPath documentPath) {
        DavPath effective = resolveVisibleVersionTarget(principal, documentPath, true);
        return requireVersionDelegate().uncheckout(principal, effective);
    }

    @Override
    public DavDocument promoteVersion(GatewayPrincipal principal, DavPath documentPath) {
        DavPath effective = resolveVisibleVersionTarget(principal, documentPath, true);
        return requireVersionDelegate().promoteVersion(principal, effective);
    }

    @Override
    public List<DavVersion> listVersions(GatewayPrincipal principal, DavPath documentPath) {
        DavPath effective = resolveVisibleVersionTarget(principal, documentPath, false);
        return requireVersionDelegate().listVersions(principal, effective);
    }

    private DavPath resolveVisibleVersionTarget(GatewayPrincipal principal, DavPath documentPath, boolean mutating) {
        DavPath effective = resolveEffectivePath(documentPath, true).orElse(documentPath);
        if (!isPathVisible(principal, effective)) {
            throw DavException.notFound("Resource not found: " + documentPath);
        }
        if (mutating && isVirtualInfoFile(effective)) {
            throw DavException.forbidden("Virtual info file cannot be versioned: " + documentPath);
        }
        return effective;
    }

    private Optional<StagedTempFile> findOwnedStagedTemp(GatewayPrincipal principal, DavPath path) {
        Optional<StagedTempFile> staged = findStagedTemp(path);
        if (staged.isEmpty()) {
            return Optional.empty();
        }
        String owner = staged.get().ownerUser();
        String caller = principal == null ? "" : principal.userId();
        if (owner == null || owner.isBlank() || !owner.equalsIgnoreCase(caller)) {
            return Optional.empty();
        }
        return staged;
    }

    private static byte[] readBoundedBytes(InputStream in, long maxBytes) throws IOException {
        if (in == null) {
            return new byte[0];
        }
        int cap = (int) Math.min(maxBytes, Integer.MAX_VALUE - 1);
        byte[] data = in.readNBytes(cap + 1);
        if (data.length > cap) {
            throw new DavException(413, "Staged Office temp file exceeds max size of " + maxBytes + " bytes");
        }
        return data;
    }

    private void enforceOverwritePolicy(GatewayPrincipal principal, DavPath targetPath) {
        if (targetPath == null || targetPath.isRoot()) {
            return;
        }
        Optional<DavNode> parent = findVisibleCollection(principal, targetPath.parent());
        if (parent.isPresent()) {
            FolderWritePolicy policy = FolderWritePolicy.fromNode(parent.get());
            if (!policy.allowFiles()) {
                throw DavException.forbidden(
                        policy.reason().isEmpty()
                                ? "Bestanden overschrijven is niet toegestaan in map '" + targetPath.parent().value() + "'."
                                : policy.reason(),
                        "folder-write-restricted"
                );
            }
        }
    }

    private void enforceMaxFileSize(GatewayPrincipal principal, DavPath targetPath, long contentLength) {
        if (contentLength <= 0 || targetPath == null || targetPath.isRoot()) {
            return;
        }
        Optional<DavNode> parent = findVisibleCollection(principal, targetPath.parent());
        if (parent.isPresent()) {
            FolderWritePolicy policy = FolderWritePolicy.fromNode(parent.get());
            long maxBytes = policy.maxFileSizeBytes();
            if (maxBytes > 0 && contentLength > maxBytes) {
                throw new DavException(
                        413,
                        "Bestand overschrijdt de maximale grootte van " + policy.maxFileSizeMb()
                                + " MB voor map '" + targetPath.parent().value() + "'."
                );
            }
        }
    }

    private void applyConventionToFolder(
            GatewayPrincipal principal,
            DavPath folderPath,
            NamingConventionRule.ConventionMatch match
    ) {
        List<DavPropertyUpdate> updates = new ArrayList<>();
        match.folderPolicy().ifPresent(policy -> updates.addAll(policy.toPropertyUpdates()));
        for (Map.Entry<DavPropertyName, String> e : match.extraProperties().entrySet()) {
            updates.add(DavPropertyUpdate.set(e.getKey(), e.getValue()));
        }
        if (!updates.isEmpty()) {
            persistOverlayUpdates(folderPath, updates);
            try {
                delegate.updateProperties(principal, folderPath, updates);
            } catch (Exception e) {
                LOG.warn("Could not persist all convention properties on {}: {}", folderPath, e.getMessage());
            }
        }
        applyInheritedMetadata(principal, folderPath, true, match.extraProperties());

        for (NamingConventionRule.TemplateSubfolder sub : match.templateSubfolders()) {
            DavPath subPath = folderPath.resolve(sub.name());
            try {
                if (delegate.find(principal, subPath).isEmpty()) {
                    delegate.createCollection(principal, subPath);
                }
                List<DavPropertyUpdate> subUpdates = new ArrayList<>();
                sub.folderPolicy().ifPresent(policy -> subUpdates.addAll(policy.toPropertyUpdates()));
                for (Map.Entry<DavPropertyName, String> e : sub.extraProperties().entrySet()) {
                    subUpdates.add(DavPropertyUpdate.set(e.getKey(), e.getValue()));
                }
                if (!subUpdates.isEmpty()) {
                    persistOverlayUpdates(subPath, subUpdates);
                    delegate.updateProperties(principal, subPath, subUpdates);
                }
                applyInheritedMetadata(principal, subPath, true, sub.extraProperties());
            } catch (Exception e) {
                LOG.warn("Could not provision template subfolder {}: {}", subPath, e.getMessage());
            }
        }
    }

    private void applyConventionToFile(
            GatewayPrincipal principal,
            DavPath filePath,
            NamingConventionRule.ConventionMatch match,
            boolean includeParentInheritance
    ) {
        List<DavPropertyUpdate> updates = new ArrayList<>();
        for (Map.Entry<DavPropertyName, String> e : match.extraProperties().entrySet()) {
            updates.add(DavPropertyUpdate.set(e.getKey(), e.getValue()));
        }
        if (!updates.isEmpty()) {
            persistOverlayUpdates(filePath, updates);
            try {
                delegate.updateProperties(principal, filePath, updates);
            } catch (Exception e) {
                LOG.warn("Could not persist all file convention properties on {}: {}", filePath, e.getMessage());
            }
        }
        if (includeParentInheritance) {
            applyInheritedMetadata(principal, filePath, false, match.extraProperties());
        }
    }

    private boolean applyInheritedMetadata(
            GatewayPrincipal principal,
            DavPath nodePath,
            boolean isCollection,
            Map<DavPropertyName, String> explicitOverrides
    ) {
        if (metadataEnrichers.isEmpty() || nodePath.isRoot()) {
            return false;
        }
        List<DavCollection> ancestors = collectAncestors(principal, nodePath.parent());
        if (ancestors.isEmpty()) {
            return false;
        }
        Map<DavPropertyName, String> merged = new LinkedHashMap<>();
        for (MetadataEnricher enricher : metadataEnrichers) {
            Map<DavPropertyName, String> produced = enricher.enrichNewNode(principal, nodePath, isCollection, ancestors);
            if (produced != null) {
                for (Map.Entry<DavPropertyName, String> e : produced.entrySet()) {
                    if (!explicitOverrides.containsKey(e.getKey())) {
                        merged.putIfAbsent(e.getKey(), e.getValue());
                    }
                }
            }
        }
        if (merged.isEmpty()) {
            return false;
        }
        List<DavPropertyUpdate> updates = new ArrayList<>();
        for (Map.Entry<DavPropertyName, String> e : merged.entrySet()) {
            updates.add(DavPropertyUpdate.set(e.getKey(), e.getValue()));
        }
        persistOverlayUpdates(nodePath, updates);
        try {
            delegate.updateProperties(principal, nodePath, updates);
        } catch (Exception e) {
            LOG.debug("Skipped persisting inherited metadata on {}: {}", nodePath, e.getMessage());
        }
        return true;
    }

    private List<DavCollection> collectAncestors(GatewayPrincipal principal, DavPath startParent) {
        List<DavCollection> ancestors = new ArrayList<>();
        DavPath cursor = startParent;
        int guard = 0;
        while (cursor != null && guard++ < 32) {
            Optional<DavCollection> cached = findFolderCached(principal, cursor);
            if (cached.isPresent()) {
                ancestors.add(cached.get());
            }
            if (cursor.isRoot()) {
                break;
            }
            cursor = cursor.parent();
        }
        return ancestors;
    }

    private Optional<DavCollection> findFolderCached(GatewayPrincipal principal, DavPath folderPath) {
        if (folderCache != null) {
            String key = folderCacheKey(principal, folderPath);
            long now = System.currentTimeMillis();
            CachedFolder hit = folderCache.get(key);
            if (hit != null && hit.expiresAtMillis() > now) {
                return Optional.of(hit.collection());
            }
        }
        Optional<DavCollection> fetched = delegate.find(principal, folderPath)
                .map(this::mergeOverlay)
                .filter(DavCollection.class::isInstance)
                .map(DavCollection.class::cast);
        fetched.ifPresent(col -> putFolderCache(principal, folderPath, col));
        return fetched;
    }

    private void putFolderCache(GatewayPrincipal principal, DavPath folderPath, DavCollection collection) {
        if (folderCache == null) {
            return;
        }
        if (folderCache.size() > MAX_FOLDER_CACHE_ENTRIES) {
            long now = System.currentTimeMillis();
            folderCache.entrySet().removeIf(e -> e.getValue().expiresAtMillis() <= now);
            if (folderCache.size() > MAX_FOLDER_CACHE_ENTRIES) {
                folderCache.clear();
            }
        }
        folderCache.put(folderCacheKey(principal, folderPath),
                new CachedFolder(collection, System.currentTimeMillis() + FOLDER_CACHE_TTL_MS));
    }

    private void invalidateFolderCache(DavPath path) {
        if (path == null || folderCache == null || folderCache.isEmpty()) {
            return;
        }
        String suffix = "|" + path.value();
        String prefix = path.isRoot() ? "|/" : suffix + "/";
        folderCache.keySet().removeIf(k -> k.endsWith(suffix) || k.contains(prefix));
    }

    private static String folderCacheKey(GatewayPrincipal principal, DavPath path) {
        String user = principal != null && principal.userId() != null ? principal.userId() : "anonymous";
        return user + "|" + path.value();
    }

    private void enforceCreateFile(GatewayPrincipal principal, DavPath targetFile, String contentType) {
        if (writePolicies.isEmpty() || targetFile.isRoot()) {
            return;
        }
        Optional<DavNode> parent = findVisibleCollection(principal, targetFile.parent());
        if (parent.isEmpty() || !(parent.get() instanceof DavCollection folder)) {
            return;
        }
        for (NodeWritePolicy policy : writePolicies) {
            NodeWritePolicy.WriteDecision decision = policy.checkCreateFile(principal, folder, targetFile, contentType);
            if (!decision.allowed()) {
                throw DavException.forbidden(decision.reason(), decision.preconditionElement());
            }
        }
    }

    private void enforceCreateFolder(GatewayPrincipal principal, DavPath targetFolder) {
        if (writePolicies.isEmpty() || targetFolder.isRoot()) {
            return;
        }
        Optional<DavNode> parent = findVisibleCollection(principal, targetFolder.parent());
        if (parent.isEmpty() || !(parent.get() instanceof DavCollection folder)) {
            return;
        }
        for (NodeWritePolicy policy : writePolicies) {
            NodeWritePolicy.WriteDecision decision = policy.checkCreateFolder(principal, folder, targetFolder);
            if (!decision.allowed()) {
                throw DavException.forbidden(decision.reason(), decision.preconditionElement());
            }
        }
    }

    private Optional<DavNode> findVisibleCollection(GatewayPrincipal principal, DavPath folderPath) {
        DavPath effective = resolveEffectivePath(folderPath, false).orElse(folderPath);
        if (!isPathVisible(principal, effective)) {
            return Optional.empty();
        }
        return findFolderCached(principal, effective)
                .filter(node -> isNodeVisible(principal, node))
                .map(DavNode.class::cast);
    }

    private void persistOverlayUpdates(DavPath path, List<DavPropertyUpdate> updates) {
        if (metadataOverlayStore == null || path == null || updates == null || updates.isEmpty()) {
            return;
        }
        try {
            Map<String, String> current = new LinkedHashMap<>(metadataOverlayStore.findNodeMetadata(path));
            boolean changed = false;
            for (DavPropertyUpdate u : updates) {
                if (u == null || u.name() == null) {
                    continue;
                }
                String ns = u.name().namespaceUri();
                // Persist folder policy, icons, and ECM convention metadata (skip ephemeral Win32 timestamps)
                if ("urn:schemas-microsoft-com:".equals(ns)) {
                    continue;
                }
                String key = ns + "|" + u.name().localName();
                if (u.operation() == DavPropertyUpdate.Operation.REMOVE || u.value() == null) {
                    changed |= current.remove(key) != null;
                } else {
                    String prev = current.put(key, u.value());
                    if (!u.value().equals(prev)) {
                        changed = true;
                    }
                }
            }
            if (changed) {
                metadataOverlayStore.saveNodeMetadata(path, current);
            }
        } catch (Exception e) {
            LOG.debug("Skipped persisting metadata overlay for {}: {}", path, e.getMessage());
        }
    }

    private void deleteOverlay(DavPath path) {
        if (metadataOverlayStore == null || path == null) {
            return;
        }
        try {
            metadataOverlayStore.deleteNodeMetadata(path);
        } catch (Exception e) {
            LOG.debug("Skipped deleting metadata overlay for {}: {}", path, e.getMessage());
        }
    }

    private DavNode mergeOverlay(DavNode node) {
        if (metadataOverlayStore == null || node == null) {
            return node;
        }
        Map<String, String> overlay = metadataOverlayStore.findNodeMetadata(node.path());
        if (overlay.isEmpty()) {
            return node;
        }
        Map<DavPropertyName, String> merged = new LinkedHashMap<>();
        if (node.customProperties() != null) {
            merged.putAll(node.customProperties());
        }
        for (Map.Entry<String, String> e : overlay.entrySet()) {
            int sep = e.getKey().indexOf('|');
            if (sep > 0 && sep + 1 < e.getKey().length()) {
                DavPropertyName propName = new DavPropertyName(
                        e.getKey().substring(0, sep),
                        e.getKey().substring(sep + 1)
                );
                merged.putIfAbsent(propName, e.getValue());
            }
        }
        if (node instanceof DavCollection col) {
            return new DavCollection(
                    col.path(), col.id(), col.displayName(),
                    col.createdAt(), col.lastModifiedAt(), col.etag(), merged
            );
        }
        if (node instanceof DavDocument doc) {
            return new DavDocument(
                    doc.path(), doc.id(), doc.displayName(), doc.contentType(), doc.contentLength(),
                    doc.createdAt(), doc.lastModifiedAt(), doc.etag(), doc.versionLabel(), doc.checkedOut(), merged
            );
        }
        return node;
    }

    private Optional<DavPath> resolveEffectivePath(DavPath requestedPath, boolean allowFileLeafMatch) {
        Optional<DavPath> aliased = resolveAlias(requestedPath);
        if (aliased.isPresent()) {
            return aliased;
        }
        return resolveConventionPath(requestedPath, allowFileLeafMatch);
    }

    private Optional<DavPath> resolveConventionPath(DavPath requestedPath, boolean allowFileLeafMatch) {
        if (requestedPath == null || requestedPath.isRoot() || namingRules.isEmpty()) {
            return Optional.empty();
        }
        String[] segments = requestedPath.value().substring(1).split("/");
        DavPath cursor = DavPath.ROOT;
        boolean changed = false;
        for (int i = 0; i < segments.length; i++) {
            String segment = segments[i];
            boolean isLast = (i == segments.length - 1);
            Optional<NamingConventionRule.ConventionMatch> folderMatch = matchFolderConvention(cursor, segment);
            if (folderMatch.isPresent()) {
                cursor = cursor.resolve(folderMatch.get().cleanName());
                changed = true;
            } else if (isLast && allowFileLeafMatch) {
                Optional<NamingConventionRule.ConventionMatch> fileMatch = matchFileConvention(cursor, segment);
                if (fileMatch.isPresent()) {
                    cursor = cursor.resolve(fileMatch.get().cleanName());
                    changed = true;
                } else {
                    cursor = cursor.resolve(segment);
                }
            } else {
                cursor = cursor.resolve(segment);
            }
        }
        return changed ? Optional.of(cursor) : Optional.empty();
    }

    private Optional<DavPath> resolveAlias(DavPath requestedPath) {
        return aliasCache == null ? Optional.empty() : aliasCache.resolve(requestedPath);
    }

    private void registerAlias(DavPath aliasPath, DavPath canonicalPath) {
        if (aliasCache != null) {
            aliasCache.register(aliasPath, canonicalPath);
        }
    }

    private void removeAlias(DavPath aliasPath) {
        if (aliasCache != null) {
            aliasCache.removeAlias(aliasPath);
        }
    }

    private void invalidateCanonicalAlias(DavPath canonicalPath) {
        if (aliasCache != null) {
            aliasCache.invalidateCanonical(canonicalPath);
        }
    }

    private static DavNode asDeletableGhostNode(DavNode node, DavPath ghostPath) {
        if (node instanceof DavCollection col) {
            // Strip folder policy/type properties so Win32FileAttributes becomes 00000010 (non-READONLY).
            // Otherwise Windows Explorer refuses to send DELETE on a stale ghost '@...' folder and
            // prompts for Administrator permissions because it cannot clear the 0x01 READONLY bit.
            return new DavCollection(
                    ghostPath,
                    col.id(),
                    ghostPath.isRoot() ? "/" : ghostPath.name(),
                    col.createdAt(),
                    col.lastModifiedAt(),
                    col.etag(),
                    Map.of()
            );
        }
        return withAliasPath(node, ghostPath);
    }

    private static DavNode withAliasPath(DavNode node, DavPath aliasPath) {
        if (node instanceof DavCollection col) {
            return new DavCollection(
                    aliasPath,
                    col.id(),
                    aliasPath.isRoot() ? "/" : aliasPath.name(),
                    col.createdAt(),
                    col.lastModifiedAt(),
                    col.etag(),
                    col.customProperties()
            );
        }
        if (node instanceof DavDocument doc) {
            return new DavDocument(
                    aliasPath,
                    doc.id(),
                    aliasPath.name(),
                    doc.contentType(),
                    doc.contentLength(),
                    doc.createdAt(),
                    doc.lastModifiedAt(),
                    doc.etag(),
                    doc.versionLabel(),
                    doc.checkedOut(),
                    doc.customProperties()
            );
        }
        return node;
    }

    private DavVersionRepository requireVersionDelegate() {
        if (delegate instanceof DavVersionRepository vr) {
            return vr;
        }
        throw DavException.notImplemented("Active backend '" + delegate.backendName() + "' does not support versioning");
    }

    private boolean isPathVisible(GatewayPrincipal principal, DavPath path) {
        for (NodeVisibilityPolicy policy : visibilityPolicies) {
            if (!policy.isPathVisible(principal, path)) {
                return false;
            }
        }
        return true;
    }

    private boolean isNodeVisible(GatewayPrincipal principal, DavNode node) {
        for (NodeVisibilityPolicy policy : visibilityPolicies) {
            if (!policy.isNodeVisible(principal, node)) {
                return false;
            }
        }
        return true;
    }

    private boolean isSilentJunkPath(DavPath path) {
        for (NodeVisibilityPolicy policy : visibilityPolicies) {
            if (policy.isSilentJunkPath(path)) {
                return true;
            }
        }
        return false;
    }

    public boolean isVirtualInfoFile(DavPath path) {
        for (NodeWritePolicy policy : writePolicies) {
            if (policy.isVirtualInfoFile(path)) {
                return true;
            }
        }
        return false;
    }

    private Optional<StagedTempFile> findStagedTemp(DavPath path) {
        if (path == null) {
            return Optional.empty();
        }
        if (tempStagingStore != null) {
            return tempStagingStore.findStagedTempFile(path);
        }
        StagedTempFile entry = fallbackTempStaging.get(path.value());
        if (entry == null || entry.isExpired(Instant.now())) {
            fallbackTempStaging.remove(path.value());
            return Optional.empty();
        }
        return Optional.of(entry);
    }

    private void saveStagedTemp(StagedTempFile file) {
        if (file == null) {
            return;
        }
        if (tempStagingStore != null) {
            tempStagingStore.saveStagedTempFile(file);
            return;
        }
        if (fallbackTempStaging.size() > 256) {
            Instant now = Instant.now();
            fallbackTempStaging.entrySet().removeIf(e -> e.getValue().isExpired(now));
        }
        fallbackTempStaging.put(file.path(), file);
    }

    private boolean deleteStagedTemp(DavPath path) {
        if (path == null) {
            return false;
        }
        if (tempStagingStore != null) {
            return tempStagingStore.deleteStagedTempFile(path);
        }
        return fallbackTempStaging.remove(path.value()) != null;
    }
}
