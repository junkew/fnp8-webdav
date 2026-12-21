package nl.ecm.gateway.backend.filenet;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.filenet.api.collection.FolderSet;
import com.filenet.api.collection.ReferentialContainmentRelationshipSet;
import com.filenet.api.constants.AutoClassify;
import com.filenet.api.constants.AutoUniqueName;
import com.filenet.api.constants.CheckinType;
import com.filenet.api.constants.DefineSecurityParentage;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.constants.ReservationType;
import com.filenet.api.core.ContentTransfer;
import com.filenet.api.core.Document;
import com.filenet.api.core.Factory;
import com.filenet.api.core.Folder;
import com.filenet.api.core.IndependentObject;
import com.filenet.api.core.IndependentlyPersistableObject;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.core.ReferentialContainmentRelationship;
import com.filenet.api.core.VersionSeries;
import com.filenet.api.property.Properties;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.filenet.FileNetExecutionBridge.AuthenticatedScope;
import nl.ecm.gateway.core.config.GatewayConfig;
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
import nl.ecm.gateway.core.service.MimeTypeResolver;
import org.jboss.logging.Logger;

/**
 * Slim IBM FileNet P8 5.7 {@link DavRepository} + {@link DavVersionRepository} adapter.
 *
 * <p>Delegates node/property mapping to {@link FileNetNodeMapper}, version lifecycle operations
 * to {@link FileNetVersionOperations}, and visibility/junk filtering to {@code FilteringDavRepository}.
 */
@ApplicationScoped
public class FileNetDavRepository implements DavRepository, DavVersionRepository {

    private static final Logger LOG = Logger.getLogger(FileNetDavRepository.class);
    private static final String DAV_NS = "DAV:";
    private static final String WIN32_NS = "urn:schemas-microsoft-com:";

    @Inject
    GatewayConfig config;

    @Inject
    FileNetExecutionBridge bridge;

    @Inject
    FileNetNodeMapper mapper;

    @Inject
    FileNetVersionOperations versions;

    @Override
    public String backendName() {
        return "filenet";
    }

    @Override
    public Set<String> aliases() {
        return Set.of("p8", "ibm-filenet");
    }

    @Override
    public boolean isReadOnly() {
        return bridge.environmentConfig().readOnly();
    }

    @Override
    public VersioningPolicy versioningPolicy() {
        return config.versioning().policy();
    }

    @Override
    public Optional<DavNode> find(GatewayPrincipal principal, DavPath path) {
        return bridge.execute(principal, os -> resolveNode(os, path));
    }

    @Override
    public List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath) {
        return bridge.execute(principal, os -> {
            Folder folder = fetchFolderOrThrow(os, collectionPath);
            List<DavNode> children = new ArrayList<>();

            FolderSet subFolders = folder.get_SubFolders();
            Iterator<?> fIt = subFolders.iterator();
            while (fIt.hasNext()) {
                Folder sub = (Folder) fIt.next();
                children.add(mapper.toCollection(collectionPath.resolve(sub.get_FolderName()), sub));
            }

            ReferentialContainmentRelationshipSet containees = folder.get_Containees();
            Iterator<?> rIt = containees.iterator();
            while (rIt.hasNext()) {
                ReferentialContainmentRelationship rcr = (ReferentialContainmentRelationship) rIt.next();
                String containmentName = rcr.get_ContainmentName();
                IndependentObject head = rcr.get_Head();
                if (head instanceof Document doc && containmentName != null && !containmentName.isBlank()) {
                    Document current = mapper.resolveCurrentVersion(os, doc);
                    children.add(mapper.toDocument(collectionPath.resolve(containmentName), containmentName, current));
                }
            }

            children.sort(Comparator.comparing(DavNode::path));
            return children;
        });
    }

    @Override
    public DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath) {
        AuthenticatedScope scope = bridge.openScope(principal);
        try {
            ObjectStore os = scope.objectStore();
            Document doc = resolveDocumentOrThrow(os, documentPath);
            Document activeDoc = mapper.resolveReadableDocument(doc);
            ContentTransfer ct = mapper.findFirstContentTransfer(activeDoc);
            if (ct == null) {
                scope.close();
                return new DavContentStream(
                        InputStream.nullInputStream(),
                        mapper.safeString(activeDoc.get_MimeType(), "application/octet-stream"),
                        0L,
                        mapper.buildDocumentEtag(activeDoc),
                        mapper.toInstant(activeDoc.get_DateLastModified())
                );
            }

            InputStream stream = ct.accessContentStream();
            long length = ct.get_ContentSize() != null ? ct.get_ContentSize().longValue() : -1L;
            String mime = mapper.safeString(ct.get_ContentType(),
                    mapper.safeString(activeDoc.get_MimeType(), "application/octet-stream"));
            return new DavContentStream(
                    stream,
                    mime,
                    length,
                    mapper.buildDocumentEtag(activeDoc),
                    mapper.toInstant(activeDoc.get_DateLastModified()),
                    scope::close
            );
        } catch (RuntimeException e) {
            scope.close();
            throw FileNetExecutionBridge.mapFileNetException(e);
        }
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
        requireWritable();
        if (documentPath.isRoot()) {
            throw DavException.methodNotAllowed("Cannot PUT to root folder");
        }
        String mime = MimeTypeResolver.resolve(contentType, documentPath.name());
        VersioningPolicy policy = versioningPolicy();

        return bridge.execute(principal, os -> {
            Folder parent = fetchFolderOrConflict(os, documentPath.parent());
            Optional<Document> existing = findDocumentInFolder(os, parent, documentPath.name());

            if (existing.isPresent()) {
                Document doc = mapper.resolveCurrentVersion(os, existing.get());
                boolean reserved = Boolean.TRUE.equals(doc.get_IsReserved());

                if (policy == VersioningPolicy.LOCK_BASED && reserved) {
                    return versions.updateReservationContent(documentPath, doc, content, contentLength, mime);
                }

                Document reservation;
                if (reserved) {
                    reservation = (Document) doc.get_Reservation();
                } else {
                    doc.checkout(ReservationType.EXCLUSIVE, null, null, null);
                    doc.save(RefreshMode.REFRESH);
                    reservation = (Document) doc.get_Reservation();
                }
                if (contentLength > 0) {
                    mapper.attachContent(reservation, content, mime, documentPath.name());
                } else {
                    reservation.set_MimeType(mime);
                }

                CheckinType checkinType = (policy == VersioningPolicy.MINOR_ON_PUT)
                        ? CheckinType.MINOR_VERSION
                        : (config.versioning().checkinAsMajorVersion()
                                ? CheckinType.MAJOR_VERSION : CheckinType.MINOR_VERSION);
                reservation.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, checkinType);
                reservation.save(RefreshMode.REFRESH);
                return mapper.toDocument(documentPath, documentPath.name(), reservation);
            }

            Document created = Factory.Document.createInstance(os, config.filenet().defaultDocumentClass());
            created.getProperties().putValue("DocumentTitle", documentPath.name());
            if (contentLength > 0) {
                mapper.attachContent(created, content, mime, documentPath.name());
            } else {
                created.set_MimeType(mime);
            }
            CheckinType initialCheckin = (policy == VersioningPolicy.MINOR_ON_PUT
                    && (contentLength == 0 || heldLockToken != null))
                    ? CheckinType.MINOR_VERSION : CheckinType.MAJOR_VERSION;
            created.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, initialCheckin);
            created.save(RefreshMode.REFRESH);

            ReferentialContainmentRelationship rcr = parent.file(
                    created, AutoUniqueName.NOT_AUTO_UNIQUE, documentPath.name(),
                    DefineSecurityParentage.DO_NOT_DEFINE_SECURITY_PARENTAGE
            );
            rcr.save(RefreshMode.NO_REFRESH);
            return mapper.toDocument(documentPath, documentPath.name(), created);
        });
    }

    @Override
    public DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath) {
        requireWritable();
        if (collectionPath.isRoot()) {
            throw DavException.methodNotAllowed("Root collection already exists");
        }
        return bridge.execute(principal, os -> {
            if (tryFetchFolder(os, collectionPath).isPresent()) {
                throw DavException.methodNotAllowed("Collection already exists: " + collectionPath);
            }
            Folder parent = fetchFolderOrConflict(os, collectionPath.parent());
            Folder created = Factory.Folder.createInstance(os, null);
            created.set_Parent(parent);
            created.set_FolderName(collectionPath.name());
            created.save(RefreshMode.REFRESH);
            return mapper.toCollection(collectionPath, created);
        });
    }

    @Override
    public void delete(GatewayPrincipal principal, DavPath path) {
        requireWritable();
        if (path.isRoot()) {
            throw DavException.forbidden("Cannot delete root folder");
        }
        bridge.execute(principal, os -> {
            Optional<Folder> folder = tryFetchFolder(os, path);
            if (folder.isPresent()) {
                folder.get().delete();
                folder.get().save(RefreshMode.NO_REFRESH);
                return null;
            }
            Folder parent = fetchFolderOrThrow(os, path.parent());
            ReferentialContainmentRelationship rcr = findRcrInFolder(parent, path.name())
                    .orElseThrow(() -> DavException.notFound("Resource not found: " + path));
            IndependentObject head = rcr.get_Head();
            rcr.delete();
            rcr.save(RefreshMode.NO_REFRESH);
            if (head instanceof Document doc) {
                VersionSeries vs = doc.get_VersionSeries();
                if (vs != null) {
                    vs.delete();
                    vs.save(RefreshMode.NO_REFRESH);
                }
            }
            return null;
        });
    }

    @Override
    public void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        requireWritable();
        if (source.equals(destination) || source.isAncestorOf(destination)) {
            throw DavException.forbidden("Cannot copy resource into itself");
        }
        bridge.execute(principal, os -> {
            Document srcDoc = resolveDocumentOrThrow(os, source);
            Folder destParent = fetchFolderOrConflict(os, destination.parent());

            Optional<ReferentialContainmentRelationship> existingDest = findRcrInFolder(destParent, destination.name());
            if (existingDest.isPresent()) {
                if (!overwrite) {
                    throw DavException.preconditionFailed("Destination exists", null);
                }
                existingDest.get().delete();
                existingDest.get().save(RefreshMode.NO_REFRESH);
            }

            Document copy = Factory.Document.createInstance(os, srcDoc.getClassName());
            copy.getProperties().putValue("DocumentTitle", destination.name());
            ContentTransfer ct = mapper.findFirstContentTransfer(srcDoc);
            if (ct != null) {
                try (InputStream in = ct.accessContentStream()) {
                    mapper.attachContent(copy, in, mapper.safeString(ct.get_ContentType(), "application/octet-stream"), destination.name());
                    copy.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, CheckinType.MAJOR_VERSION);
                    copy.save(RefreshMode.REFRESH);
                } catch (Exception e) {
                    throw DavException.internalError("Failed copying document content", e);
                }
            } else {
                copy.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, CheckinType.MAJOR_VERSION);
                copy.save(RefreshMode.REFRESH);
            }

            ReferentialContainmentRelationship rcr = destParent.file(
                    copy, AutoUniqueName.NOT_AUTO_UNIQUE, destination.name(),
                    DefineSecurityParentage.DO_NOT_DEFINE_SECURITY_PARENTAGE
            );
            rcr.save(RefreshMode.NO_REFRESH);
            return null;
        });
    }

    @Override
    public void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        requireWritable();
        if (source.isRoot()) {
            throw DavException.forbidden("Cannot move root folder");
        }
        bridge.execute(principal, os -> {
            Optional<Folder> srcFolder = tryFetchFolder(os, source);
            Folder destParent = fetchFolderOrConflict(os, destination.parent());
            if (srcFolder.isPresent()) {
                Folder f = srcFolder.get();
                f.set_Parent(destParent);
                f.set_FolderName(destination.name());
                f.save(RefreshMode.REFRESH);
                return null;
            }

            Folder srcParent = fetchFolderOrThrow(os, source.parent());
            ReferentialContainmentRelationship srcRcr = findRcrInFolder(srcParent, source.name())
                    .orElseThrow(() -> DavException.notFound("Source not found: " + source));
            IndependentObject head = srcRcr.get_Head();
            if (!(head instanceof IndependentlyPersistableObject persistableHead)) {
                throw DavException.conflict("Source object cannot be re-filed: " + source);
            }

            Optional<ReferentialContainmentRelationship> existingDest = findRcrInFolder(destParent, destination.name());
            if (existingDest.isPresent()) {
                if (!overwrite) {
                    throw DavException.preconditionFailed("Destination already exists", null);
                }
                existingDest.get().delete();
                existingDest.get().save(RefreshMode.NO_REFRESH);
            }

            ReferentialContainmentRelationship newRcr = destParent.file(
                    persistableHead, AutoUniqueName.NOT_AUTO_UNIQUE, destination.name(),
                    DefineSecurityParentage.DO_NOT_DEFINE_SECURITY_PARENTAGE
            );
            newRcr.save(RefreshMode.NO_REFRESH);
            srcRcr.delete();
            srcRcr.save(RefreshMode.NO_REFRESH);

            if (persistableHead instanceof Document doc) {
                try {
                    Document refreshed = Factory.Document.fetchInstance(os, doc.get_Id(), null);
                    refreshed.getProperties().putValue("DocumentTitle", destination.name());
                    refreshed.save(RefreshMode.NO_REFRESH);
                } catch (Exception e) {
                    LOG.debugf("Could not update DocumentTitle on rename to %s: %s", destination.name(), e.getMessage());
                }
            }
            return null;
        });
    }

    @Override
    public Map<DavPropertyName, Integer> updateProperties(
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    ) {
        requireWritable();
        boolean hasFileNetProp = false;
        for (DavPropertyUpdate u : updates) {
            String ns = u.name().namespaceUri();
            if (FileNetNodeMapper.FILENET_NAMESPACE.equals(ns)
                    || FolderWritePolicy.POLICY_NAMESPACE.equals(ns)) {
                hasFileNetProp = true;
                break;
            }
        }
        if (!hasFileNetProp) {
            Map<DavPropertyName, Integer> results = new LinkedHashMap<>();
            for (DavPropertyUpdate u : updates) {
                if (config.webdav().msWdvmeEnabled() && WIN32_NS.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 200);
                } else {
                    results.put(u.name(), 403);
                }
            }
            return results;
        }
        return bridge.execute(principal, os -> {
            IndependentObject target = resolveFolderOrDocumentOrThrow(os, path);
            Properties props = target.getProperties();
            Map<DavPropertyName, Integer> results = new LinkedHashMap<>();
            boolean dirty = false;

            for (DavPropertyUpdate u : updates) {
                if (DAV_NS.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 403);
                } else if (config.webdav().msWdvmeEnabled() && WIN32_NS.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 200);
                } else if (!FileNetNodeMapper.FILENET_NAMESPACE.equals(u.name().namespaceUri())
                        && !FolderWritePolicy.POLICY_NAMESPACE.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 403);
                } else {
                    try {
                        Object coerced = coerceFileNetPropertyValue(u);
                        props.putObjectValue(u.name().localName(), coerced);
                        results.put(u.name(), 200);
                        dirty = true;
                    } catch (Exception e) {
                        LOG.warnf("Failed updating FileNet property %s on %s: %s", u.name().localName(), path, e.getMessage());
                        results.put(u.name(), 409);
                    }
                }
            }

            if (dirty) {
                if (target instanceof Document doc) {
                    doc.save(RefreshMode.REFRESH);
                } else if (target instanceof Folder folder) {
                    folder.save(RefreshMode.REFRESH);
                }
            }
            return results;
        });
    }

    private static Object coerceFileNetPropertyValue(DavPropertyUpdate update) {
        if (update.operation() != DavPropertyUpdate.Operation.SET) {
            return null;
        }
        String value = update.value();
        if (FolderWritePolicy.POLICY_NAMESPACE.equals(update.name().namespaceUri())) {
            String local = update.name().localName();
            if ("allowFiles".equalsIgnoreCase(local) || "allowSubfolders".equalsIgnoreCase(local)) {
                return Boolean.parseBoolean(value);
            }
        }
        return value;
    }

    @Override
    public DavDocument checkout(GatewayPrincipal principal, DavPath documentPath) {
        requireWritable();
        return bridge.execute(principal, os -> versions.checkout(documentPath, resolveDocumentOrThrow(os, documentPath)));
    }

    @Override
    public DavDocument updateReservationContent(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    ) {
        requireWritable();
        String mime = MimeTypeResolver.resolve(contentType, documentPath.name());
        return bridge.execute(principal, os -> versions.updateReservationContent(
                documentPath, resolveDocumentOrThrow(os, documentPath), content, contentLength, mime
        ));
    }

    @Override
    public DavDocument checkin(GatewayPrincipal principal, DavPath documentPath, boolean majorVersion) {
        requireWritable();
        return bridge.execute(principal, os -> versions.checkin(documentPath, resolveDocumentOrThrow(os, documentPath), majorVersion));
    }

    @Override
    public DavDocument uncheckout(GatewayPrincipal principal, DavPath documentPath) {
        requireWritable();
        return bridge.execute(principal, os -> versions.uncheckout(documentPath, resolveDocumentOrThrow(os, documentPath)));
    }

    @Override
    public DavDocument promoteVersion(GatewayPrincipal principal, DavPath documentPath) {
        requireWritable();
        return bridge.execute(principal, os -> versions.promoteVersion(os, documentPath, resolveDocumentOrThrow(os, documentPath)));
    }

    @Override
    public List<DavVersion> listVersions(GatewayPrincipal principal, DavPath documentPath) {
        return bridge.execute(principal, os -> versions.listVersions(resolveDocumentOrThrow(os, documentPath)));
    }

    private Optional<DavNode> resolveNode(ObjectStore os, DavPath path) {
        Optional<Folder> folder = tryFetchFolder(os, path);
        if (folder.isPresent()) {
            return Optional.of(mapper.toCollection(path, folder.get()));
        }
        if (path.isRoot()) {
            return Optional.empty();
        }
        Optional<Folder> parent = tryFetchFolder(os, path.parent());
        if (parent.isEmpty()) {
            return Optional.empty();
        }
        return findDocumentInFolder(os, parent.get(), path.name())
                .map(doc -> mapper.toDocument(path, path.name(), doc));
    }

    IndependentObject resolveFolderOrDocumentOrThrow(ObjectStore os, DavPath path) {
        Optional<Folder> folder = tryFetchFolder(os, path);
        return folder.isPresent() ? folder.get() : resolveDocumentOrThrow(os, path);
    }

    private Document resolveDocumentOrThrow(ObjectStore os, DavPath path) {
        if (path.isRoot()) {
            throw DavException.methodNotAllowed("Root path is a collection, not a document");
        }
        Folder parent = fetchFolderOrThrow(os, path.parent());
        return findDocumentInFolder(os, parent, path.name())
                .orElseThrow(() -> DavException.notFound("Document not found: " + path));
    }

    private Folder fetchFolderOrThrow(ObjectStore os, DavPath path) {
        return tryFetchFolder(os, path).orElseThrow(() -> DavException.notFound("Collection not found: " + path));
    }

    private Folder fetchFolderOrConflict(ObjectStore os, DavPath path) {
        return tryFetchFolder(os, path).orElseThrow(() -> DavException.conflict("Parent collection does not exist: " + path));
    }

    private Optional<Folder> tryFetchFolder(ObjectStore os, DavPath path) {
        try {
            return Optional.of(Factory.Folder.fetchInstance(os, toFileNetPath(path), null));
        } catch (RuntimeException e) {
            if (FileNetExecutionBridge.isNotFound(e)) {
                return Optional.empty();
            }
            throw FileNetExecutionBridge.mapFileNetException(e);
        }
    }

    private Optional<Document> findDocumentInFolder(ObjectStore os, Folder parent, String containmentName) {
        return findRcrInFolder(parent, containmentName)
                .map(ReferentialContainmentRelationship::get_Head)
                .filter(Document.class::isInstance)
                .map(Document.class::cast)
                .map(doc -> Factory.Document.fetchInstance(os, doc.get_Id(), null))
                .map(doc -> mapper.resolveCurrentVersion(os, doc));
    }

    private Optional<ReferentialContainmentRelationship> findRcrInFolder(Folder parent, String containmentName) {
        ReferentialContainmentRelationshipSet set = parent.get_Containees();
        Iterator<?> it = set.iterator();
        while (it.hasNext()) {
            ReferentialContainmentRelationship rcr = (ReferentialContainmentRelationship) it.next();
            if (containmentName.equals(rcr.get_ContainmentName())) {
                return Optional.of(rcr);
            }
        }
        return Optional.empty();
    }

    private String toFileNetPath(DavPath davPath) {
        String root = config.filenet().rootFolder();
        if (root == null || root.isBlank() || "/".equals(root.trim())) {
            return davPath.value();
        }
        DavPath rootPath = DavPath.of(root);
        return davPath.isRoot() ? rootPath.value() : DavPath.of(rootPath.value() + davPath.value()).value();
    }

    private void requireWritable() {
        if (isReadOnly()) {
            throw DavException.forbidden("FileNet environment [" + bridge.environmentConfig().environment() + "] is read-only");
        }
    }
}
