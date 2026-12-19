package nl.ecm.gateway.core.service;

import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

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
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DavVersionRepository;
import nl.ecm.gateway.core.port.MetadataEnricher;
import nl.ecm.gateway.core.port.NamingConventionRule;
import nl.ecm.gateway.core.port.NodeVisibilityPolicy;
import nl.ecm.gateway.core.port.NodeWritePolicy;
import org.jboss.logging.Logger;

/**
 * Decorator Pattern around any {@link DavRepository} that enforces all CDI
 * {@link NodeVisibilityPolicy}, {@link NodeWritePolicy}, {@link NamingConventionRule}, and
 * {@link MetadataEnricher} beans uniformly across both WebDAV and WOPI.
 */
public final class FilteringDavRepository implements DavRepository, DavVersionRepository {

    private static final Logger LOG = Logger.getLogger(FilteringDavRepository.class);

    private final DavRepository delegate;
    private final List<NodeVisibilityPolicy> visibilityPolicies;
    private final List<NodeWritePolicy> writePolicies;
    private final List<NamingConventionRule> namingRules;
    private final List<MetadataEnricher> metadataEnrichers;
    private final ShortLivedPathAliasCache aliasCache;

    public FilteringDavRepository(DavRepository delegate, List<NodeVisibilityPolicy> visibilityPolicies) {
        this(delegate, visibilityPolicies, List.of(), List.of(), List.of(), null);
    }

    public FilteringDavRepository(
            DavRepository delegate,
            List<NodeVisibilityPolicy> visibilityPolicies,
            List<NodeWritePolicy> writePolicies
    ) {
        this(delegate, visibilityPolicies, writePolicies, List.of(), List.of(), null);
    }

    public FilteringDavRepository(
            DavRepository delegate,
            List<NodeVisibilityPolicy> visibilityPolicies,
            List<NodeWritePolicy> writePolicies,
            List<NamingConventionRule> namingRules,
            List<MetadataEnricher> metadataEnrichers,
            ShortLivedPathAliasCache aliasCache
    ) {
        this.delegate = delegate;
        this.visibilityPolicies = List.copyOf(visibilityPolicies);
        this.writePolicies = List.copyOf(writePolicies);
        this.namingRules = List.copyOf(namingRules);
        this.metadataEnrichers = List.copyOf(metadataEnrichers);
        this.aliasCache = aliasCache;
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
        if (isVirtualInfoFile(path)) {
            Optional<DavNode> parent = findVisibleCollection(principal, path.parent());
            if (parent.isPresent() && parent.get() instanceof DavCollection folder) {
                for (NodeWritePolicy policy : writePolicies) {
                    if (policy.isVirtualInfoFile(path)) {
                        Optional<DavDocument> virtualDoc = policy.synthesizeVirtualInfoFile(principal, folder);
                        if (virtualDoc.isPresent() && virtualDoc.get().path().name().equalsIgnoreCase(path.name())) {
                            return Optional.of(virtualDoc.get());
                        }
                    }
                }
            }
        }
        if (!isPathVisible(principal, path)) {
            return Optional.empty();
        }
        Optional<DavNode> direct = delegate.find(principal, path)
                .filter(node -> isNodeVisible(principal, node));
        if (direct.isPresent()) {
            return direct;
        }
        Optional<DavPath> aliased = resolveAlias(path);
        if (aliased.isPresent()) {
            return delegate.find(principal, aliased.get())
                    .filter(node -> isNodeVisible(principal, node))
                    .map(node -> withAliasPath(node, path));
        }
        return Optional.empty();
    }

    @Override
    public List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath) {
        DavPath effectivePath = resolveAlias(collectionPath).orElse(collectionPath);
        if (!isPathVisible(principal, effectivePath)) {
            throw DavException.notFound("Collection not found: " + collectionPath);
        }
        Optional<DavNode> parentNode = delegate.find(principal, effectivePath)
                .filter(node -> isNodeVisible(principal, node));
        if (parentNode.isEmpty()) {
            throw DavException.notFound("Collection not found: " + collectionPath);
        }

        List<DavNode> visible = new ArrayList<>();
        for (DavNode child : delegate.listChildren(principal, effectivePath)) {
            if (isNodeVisible(principal, child)) {
                visible.add(child);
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
        return List.copyOf(visible);
    }

    @Override
    public DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath) {
        if (isVirtualInfoFile(documentPath)) {
            Optional<DavNode> parent = findVisibleCollection(principal, documentPath.parent());
            if (parent.isPresent() && parent.get() instanceof DavCollection folder) {
                for (NodeWritePolicy policy : writePolicies) {
                    if (policy.isVirtualInfoFile(documentPath)) {
                        Optional<DavContentStream> stream = policy.openVirtualInfoFile(principal, folder, documentPath);
                        if (stream.isPresent()) {
                            return stream.get();
                        }
                    }
                }
            }
        }
        if (!isPathVisible(principal, documentPath)) {
            throw DavException.notFound("Document not found: " + documentPath);
        }
        DavPath effectivePath = resolveAlias(documentPath).orElse(documentPath);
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
        if (isSilentJunkPath(documentPath)) {
            Instant now = Instant.now();
            return new DavDocument(
                    documentPath, "ignored", documentPath.name(), "application/octet-stream",
                    0L, now, now, "\"ignored\"", "0.0", false, Map.of()
            );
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

        Optional<NamingConventionRule.ConventionMatch> fileMatch = documentPath.isRoot()
                ? Optional.empty()
                : matchFileConvention(documentPath.parent(), documentPath.name());
        DavPath targetPath = fileMatch
                .map(m -> documentPath.parent().resolve(m.cleanName()))
                .orElse(documentPath);

        if (fileMatch.isPresent()) {
            WindowsNameValidator.validateSegment(targetPath.name(), false);
            if (!isPathVisible(principal, targetPath) || isVirtualInfoFile(targetPath)) {
                throw DavException.forbidden("Access denied to target path: " + targetPath);
            }
        }

        boolean creatingNew = delegate.find(principal, targetPath).isEmpty();
        if (creatingNew) {
            enforceCreateFile(principal, targetPath, contentType);
        }
        DavDocument saved = delegate.putDocument(principal, targetPath, content, contentLength, contentType, heldLockToken);
        if (fileMatch.isPresent()) {
            applyConventionToFile(principal, targetPath, fileMatch.get(), creatingNew);
            registerAlias(documentPath, targetPath);
            LOG.infof("Applied file convention on PUT: '%s' -> '%s' (%s)",
                    documentPath.value(), targetPath.value(), fileMatch.get().summary());
            return delegate.find(principal, targetPath)
                    .filter(DavDocument.class::isInstance)
                    .map(DavDocument.class::cast)
                    .orElse(saved);
        }
        if (creatingNew) {
            applyInheritedMetadata(principal, targetPath, false, Map.of());
            return delegate.find(principal, targetPath)
                    .filter(DavDocument.class::isInstance)
                    .map(DavDocument.class::cast)
                    .orElse(saved);
        }
        return saved;
    }

    @Override
    public DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath) {
        if (!isPathVisible(principal, collectionPath)) {
            throw DavException.forbidden("Cannot create hidden path: " + collectionPath);
        }
        if (!collectionPath.isRoot()) {
            WindowsNameValidator.validateSegment(collectionPath.name(), true);
        }
        Optional<NamingConventionRule.ConventionMatch> match = collectionPath.isRoot()
                ? Optional.empty()
                : matchFolderConvention(collectionPath.parent(), collectionPath.name());

        DavPath targetPath = match
                .map(m -> collectionPath.parent().resolve(m.cleanName()))
                .orElse(collectionPath);

        if (match.isPresent()) {
            WindowsNameValidator.validateSegment(targetPath.name(), true);
        }
        if (!isPathVisible(principal, targetPath)) {
            throw DavException.forbidden("Cannot create hidden path: " + targetPath);
        }
        enforceCreateFolder(principal, targetPath);

        DavCollection created = delegate.createCollection(principal, targetPath);
        if (match.isPresent()) {
            applyConventionToFolder(principal, targetPath, match.get());
            registerAlias(collectionPath, targetPath);
            LOG.infof("Applied folder convention on MKCOL: '%s' -> '%s' (%s)",
                    collectionPath.value(), targetPath.value(), match.get().summary());
        } else {
            applyInheritedMetadata(principal, targetPath, true, Map.of());
        }
        return delegate.find(principal, targetPath)
                .filter(DavCollection.class::isInstance)
                .map(DavCollection.class::cast)
                .orElse(created);
    }

    @Override
    public void delete(GatewayPrincipal principal, DavPath path) {
        if (isSilentJunkPath(path)) {
            return;
        }
        if (isVirtualInfoFile(path)) {
            throw DavException.forbidden(
                    "'" + path.name() + "' is een automatisch gegenereerd alleen-lezen uitlegbestand en kan niet worden verwijderd.",
                    "folder-write-restricted"
            );
        }
        DavPath effectivePath = resolveAlias(path).orElse(path);
        if (!isPathVisible(principal, effectivePath)) {
            throw DavException.notFound("Resource not found: " + path);
        }
        delegate.delete(principal, effectivePath);
    }

    @Override
    public void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        DavPath effectiveSource = resolveAlias(source).orElse(source);
        if (!isPathVisible(principal, effectiveSource)) {
            throw DavException.notFound("Source not found: " + source);
        }
        if (!isPathVisible(principal, destination)) {
            throw DavException.forbidden("Destination path is hidden: " + destination);
        }
        if (isVirtualInfoFile(destination)) {
            throw DavException.forbidden(
                    "Kan niet overschrijven: '" + destination.name() + "' is een alleen-lezen mapregels-bestand.",
                    "folder-write-restricted"
            );
        }
        Optional<DavNode> srcNode = delegate.find(principal, effectiveSource);
        boolean isCollection = false;
        if (srcNode.isPresent()) {
            isCollection = srcNode.get().isCollection();
            if (!destination.isRoot()) {
                WindowsNameValidator.validateSegment(destination.name(), isCollection);
            }
            if (isCollection) {
                enforceCreateFolder(principal, destination);
            } else {
                String contentType = srcNode.get() instanceof DavDocument doc ? doc.contentType() : null;
                enforceCreateFile(principal, destination, contentType);
            }
        }
        delegate.copy(principal, effectiveSource, destination, overwrite);
        if (srcNode.isPresent()) {
            applyInheritedMetadata(principal, destination, isCollection, Map.of());
        }
    }

    @Override
    public void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        DavPath effectiveSource = resolveAlias(source).orElse(source);
        if (!isPathVisible(principal, effectiveSource)) {
            throw DavException.notFound("Source not found: " + source);
        }
        if (!isPathVisible(principal, destination)) {
            throw DavException.forbidden("Destination path is hidden: " + destination);
        }
        if (isVirtualInfoFile(effectiveSource) || isVirtualInfoFile(destination)) {
            throw DavException.forbidden(
                    "Het alleen-lezen mapregels-bestand kan niet worden verplaatst of hernoemd.",
                    "folder-write-restricted"
            );
        }

        Optional<DavNode> srcNode = delegate.find(principal, effectiveSource);
        DavPath targetDest = destination;
        Optional<NamingConventionRule.ConventionMatch> folderMatch = Optional.empty();
        Optional<NamingConventionRule.ConventionMatch> fileMatch = Optional.empty();

        if (srcNode.isPresent()) {
            boolean isCollection = srcNode.get().isCollection();
            if (!destination.isRoot()) {
                WindowsNameValidator.validateSegment(destination.name(), isCollection);
            }
            if (isCollection) {
                folderMatch = destination.isRoot()
                        ? Optional.empty()
                        : matchFolderConvention(destination.parent(), destination.name());
                if (folderMatch.isPresent()) {
                    targetDest = destination.parent().resolve(folderMatch.get().cleanName());
                    WindowsNameValidator.validateSegment(targetDest.name(), true);
                    if (!isPathVisible(principal, targetDest)) {
                        throw DavException.forbidden("Destination path is hidden: " + targetDest);
                    }
                }
                if (!effectiveSource.parent().equals(targetDest.parent())) {
                    enforceCreateFolder(principal, targetDest);
                }
            } else {
                fileMatch = destination.isRoot()
                        ? Optional.empty()
                        : matchFileConvention(destination.parent(), destination.name());
                if (fileMatch.isPresent()) {
                    targetDest = destination.parent().resolve(fileMatch.get().cleanName());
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

        if (folderMatch.isPresent()) {
            applyConventionToFolder(principal, targetDest, folderMatch.get());
            registerAlias(destination, targetDest);
            LOG.infof("Applied folder convention on MOVE: '%s' -> '%s' (alias '%s' active) (%s)",
                    effectiveSource.value(), targetDest.value(), destination.value(), folderMatch.get().summary());
        } else if (fileMatch.isPresent()) {
            boolean movedAcrossFolders = !effectiveSource.parent().equals(targetDest.parent());
            applyConventionToFile(principal, targetDest, fileMatch.get(), movedAcrossFolders);
            registerAlias(destination, targetDest);
            LOG.infof("Applied file convention on MOVE: '%s' -> '%s' (alias '%s' active) (%s)",
                    effectiveSource.value(), targetDest.value(), destination.value(), fileMatch.get().summary());
        } else if (srcNode.isPresent() && !effectiveSource.parent().equals(targetDest.parent())) {
            applyInheritedMetadata(principal, targetDest, srcNode.get().isCollection(), Map.of());
        }
    }

    @Override
    public Map<DavPropertyName, Integer> updateProperties(
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    ) {
        if (isVirtualInfoFile(path)) {
            throw DavException.forbidden(
                    "Eigenschappen van het alleen-lezen mapregels-bestand kunnen niet worden gewijzigd.",
                    "folder-write-restricted"
            );
        }
        DavPath effectivePath = resolveAlias(path).orElse(path);
        if (!isPathVisible(principal, effectivePath)) {
            throw DavException.notFound("Resource not found: " + path);
        }
        return delegate.updateProperties(principal, effectivePath, updates);
    }

    public boolean supportsVersioning() {
        return delegate instanceof DavVersionRepository;
    }

    @Override
    public DavDocument checkout(GatewayPrincipal principal, DavPath documentPath) {
        return requireVersionDelegate().checkout(principal, documentPath);
    }

    @Override
    public DavDocument updateReservationContent(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    ) {
        return requireVersionDelegate().updateReservationContent(principal, documentPath, content, contentLength, contentType);
    }

    @Override
    public DavDocument checkin(GatewayPrincipal principal, DavPath documentPath, boolean majorVersion) {
        return requireVersionDelegate().checkin(principal, documentPath, majorVersion);
    }

    @Override
    public DavDocument uncheckout(GatewayPrincipal principal, DavPath documentPath) {
        return requireVersionDelegate().uncheckout(principal, documentPath);
    }

    @Override
    public DavDocument promoteVersion(GatewayPrincipal principal, DavPath documentPath) {
        return requireVersionDelegate().promoteVersion(principal, documentPath);
    }

    @Override
    public List<DavVersion> listVersions(GatewayPrincipal principal, DavPath documentPath) {
        return requireVersionDelegate().listVersions(principal, documentPath);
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
            try {
                delegate.updateProperties(principal, folderPath, updates);
            } catch (Exception e) {
                LOG.warnf("Could not persist all convention properties on %s: %s", folderPath, e.getMessage());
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
                    delegate.updateProperties(principal, subPath, subUpdates);
                }
                applyInheritedMetadata(principal, subPath, true, sub.extraProperties());
            } catch (Exception e) {
                LOG.warnf("Could not provision template subfolder %s: %s", subPath, e.getMessage());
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
            try {
                delegate.updateProperties(principal, filePath, updates);
            } catch (Exception e) {
                LOG.warnf("Could not persist all file convention properties on %s: %s", filePath, e.getMessage());
            }
        }
        if (includeParentInheritance) {
            applyInheritedMetadata(principal, filePath, false, match.extraProperties());
        }
    }

    private void applyInheritedMetadata(
            GatewayPrincipal principal,
            DavPath nodePath,
            boolean isCollection,
            Map<DavPropertyName, String> explicitOverrides
    ) {
        if (metadataEnrichers.isEmpty() || nodePath.isRoot()) {
            return;
        }
        List<DavCollection> ancestors = collectAncestors(principal, nodePath.parent());
        if (ancestors.isEmpty()) {
            return;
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
            return;
        }
        List<DavPropertyUpdate> updates = new ArrayList<>();
        for (Map.Entry<DavPropertyName, String> e : merged.entrySet()) {
            updates.add(DavPropertyUpdate.set(e.getKey(), e.getValue()));
        }
        try {
            delegate.updateProperties(principal, nodePath, updates);
        } catch (Exception e) {
            LOG.debugf("Skipped persisting inherited metadata on %s: %s", nodePath, e.getMessage());
        }
    }

    private List<DavCollection> collectAncestors(GatewayPrincipal principal, DavPath startParent) {
        List<DavCollection> ancestors = new ArrayList<>();
        DavPath cursor = startParent;
        int guard = 0;
        while (cursor != null && guard++ < 32) {
            Optional<DavNode> node = delegate.find(principal, cursor);
            if (node.isPresent() && node.get() instanceof DavCollection col) {
                ancestors.add(col);
            }
            if (cursor.isRoot()) {
                break;
            }
            cursor = cursor.parent();
        }
        return ancestors;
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
        DavPath effective = resolveAlias(folderPath).orElse(folderPath);
        if (!isPathVisible(principal, effective)) {
            return Optional.empty();
        }
        return delegate.find(principal, effective)
                .filter(DavNode::isCollection)
                .filter(node -> isNodeVisible(principal, node));
    }

    private Optional<DavPath> resolveAlias(DavPath requestedPath) {
        return aliasCache == null ? Optional.empty() : aliasCache.resolve(requestedPath);
    }

    private void registerAlias(DavPath aliasPath, DavPath canonicalPath) {
        if (aliasCache != null) {
            aliasCache.register(aliasPath, canonicalPath);
        }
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

    private boolean isVirtualInfoFile(DavPath path) {
        for (NodeWritePolicy policy : writePolicies) {
            if (policy.isVirtualInfoFile(path)) {
                return true;
            }
        }
        return false;
    }
}
