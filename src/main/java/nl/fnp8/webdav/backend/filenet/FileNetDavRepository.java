package nl.fnp8.webdav.backend.filenet;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.filenet.api.collection.ContentElementList;
import com.filenet.api.collection.FolderSet;
import com.filenet.api.collection.ReferentialContainmentRelationshipSet;
import com.filenet.api.collection.VersionableSet;
import com.filenet.api.constants.AutoClassify;
import com.filenet.api.constants.AutoUniqueName;
import com.filenet.api.constants.CheckinType;
import com.filenet.api.constants.DefineSecurityParentage;
import com.filenet.api.constants.PropertyState;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.constants.ReservationType;
import com.filenet.api.constants.VersionStatus;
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
import com.filenet.api.property.Property;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.backend.filenet.FileNetExecutionBridge.AuthenticatedScope;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.protocol.xml.DavNamespaces;
import nl.fnp8.webdav.spi.DavCollection;
import nl.fnp8.webdav.spi.DavContentStream;
import nl.fnp8.webdav.spi.DavDocument;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavNode;
import nl.fnp8.webdav.spi.DavPath;
import nl.fnp8.webdav.spi.DavPrincipal;
import nl.fnp8.webdav.spi.DavPropertyName;
import nl.fnp8.webdav.spi.DavPropertyUpdate;
import nl.fnp8.webdav.spi.DavRepository;
import nl.fnp8.webdav.spi.DavVersion;
import nl.fnp8.webdav.spi.DavVersionRepository;
import nl.fnp8.webdav.spi.VersioningPolicy;
import org.jboss.logging.Logger;

/**
 * IBM FileNet P8 5.7 backend adapter implementing both {@link DavRepository} (RFC 4918)
 * and {@link DavVersionRepository} (RFC 3253 DeltaV).
 *
 * <p>Maps WebDAV paths strictly onto FileNet {@code Folder.PathName} +
 * {@code ReferentialContainmentRelationship.ContainmentName} so multi-filing and duplicate
 * {@code DocumentTitle} values are handled deterministically.
 */
@ApplicationScoped
public class FileNetDavRepository implements DavRepository, DavVersionRepository {

    private static final Logger LOG = Logger.getLogger(FileNetDavRepository.class);

    private static final Set<String> SYSTEM_SKIP_PROPS = Set.of(
            "Id", "Name", "DateCreated", "DateLastModified", "ContentSize", "MimeType",
            "MajorVersionNumber", "MinorVersionNumber", "IsReserved", "IsCurrentVersion"
    );

    @Inject
    WebDavConfig config;

    @Inject
    FileNetExecutionBridge bridge;

    @Override
    public String backendName() {
        FileNetEnvironmentConfig cfg = bridge.environmentConfig();
        return "filenet[" + cfg.environment() + "/" + cfg.objectStoreName() + "]";
    }

    @Override
    public boolean isReadOnly() {
        return bridge.environmentConfig().readOnly();
    }

    @Override
    public VersioningPolicy versioningPolicy() {
        return config.versioningPolicy();
    }

    @Override
    public Optional<DavNode> find(DavPrincipal principal, DavPath path) {
        if (isIgnoredJunkFile(path)) {
            return Optional.empty();
        }
        return bridge.execute(principal, os -> resolveNode(os, path));
    }

    @Override
    public List<DavNode> listChildren(DavPrincipal principal, DavPath collectionPath) {
        return bridge.execute(principal, os -> {
            Folder folder = fetchFolderOrThrow(os, collectionPath);
            List<DavNode> children = new ArrayList<>();

            FolderSet subFolders = folder.get_SubFolders();
            Iterator<?> fIt = subFolders.iterator();
            while (fIt.hasNext()) {
                Folder sub = (Folder) fIt.next();
                DavPath childPath = collectionPath.resolve(sub.get_FolderName());
                children.add(toCollection(childPath, sub));
            }

            ReferentialContainmentRelationshipSet containees = folder.get_Containees();
            Iterator<?> rIt = containees.iterator();
            while (rIt.hasNext()) {
                ReferentialContainmentRelationship rcr = (ReferentialContainmentRelationship) rIt.next();
                String containmentName = rcr.get_ContainmentName();
                IndependentObject head = rcr.get_Head();
                if (head instanceof Document doc && containmentName != null && !containmentName.isBlank()) {
                    DavPath childPath = collectionPath.resolve(containmentName);
                    if (!isIgnoredJunkFile(childPath)) {
                        Document current = resolveCurrentVersion(os, doc);
                        children.add(toDocument(childPath, containmentName, current));
                    }
                }
            }

            children.sort(Comparator.comparing(DavNode::path));
            return children;
        });
    }

    @Override
    public DavContentStream openContent(DavPrincipal principal, DavPath documentPath) {
        AuthenticatedScope scope = bridge.openScope(principal);
        try {
            ObjectStore os = scope.objectStore();
            Document doc = resolveDocumentOrThrow(os, documentPath);
            Document activeDoc = resolveReadableDocument(doc);
            ContentTransfer ct = findFirstContentTransfer(activeDoc);
            if (ct == null) {
                scope.close();
                return new DavContentStream(
                        InputStream.nullInputStream(),
                        safeString(activeDoc.get_MimeType(), "application/octet-stream"),
                        0L,
                        buildDocumentEtag(activeDoc),
                        toInstant(activeDoc.get_DateLastModified())
                );
            }

            InputStream stream = ct.accessContentStream();
            long length = ct.get_ContentSize() != null ? ct.get_ContentSize().longValue() : -1L;
            String mime = safeString(ct.get_ContentType(), safeString(activeDoc.get_MimeType(), "application/octet-stream"));
            return new DavContentStream(
                    stream,
                    mime,
                    length,
                    buildDocumentEtag(activeDoc),
                    toInstant(activeDoc.get_DateLastModified()),
                    scope::close
            );
        } catch (RuntimeException e) {
            scope.close();
            throw FileNetExecutionBridge.mapFileNetException(e);
        }
    }

    @Override
    public DavDocument putDocument(
            DavPrincipal principal,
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
        if (isIgnoredJunkFile(documentPath)) {
            Instant now = Instant.now();
            return new DavDocument(
                    documentPath, "ignored", documentPath.name(), "application/octet-stream",
                    0L, now, now, "\"ignored\"", "0.0", false, Map.of()
            );
        }

        String mime = resolveContentType(contentType, documentPath.name());
        return bridge.execute(principal, os -> {
            Folder parent = fetchFolderOrConflict(os, documentPath.parent());
            Optional<Document> existing = findDocumentInFolder(os, parent, documentPath.name());

            if (existing.isPresent()) {
                Document doc = (Document) existing.get().get_CurrentVersion();
                boolean reserved = Boolean.TRUE.equals(doc.get_IsReserved());

                if (config.versioningPolicy() == VersioningPolicy.LOCK_BASED && reserved) {
                    Document reservation = (Document) doc.get_Reservation();
                    if (contentLength > 0) {
                        attachContent(reservation, content, mime, documentPath.name());
                    } else {
                        reservation.set_MimeType(mime);
                    }
                    reservation.save(RefreshMode.REFRESH);
                    return toDocument(documentPath, documentPath.name(), reservation);
                }

                // MINOR_ON_PUT, AUTO_VERSION, or unlocked PUT under LOCK_BASED:
                // checkout -> update content -> immediate checkin (no dangling Reservation on crash!)
                Document reservation;
                if (reserved) {
                    reservation = (Document) doc.get_Reservation();
                } else {
                    doc.checkout(ReservationType.EXCLUSIVE, null, null, null);
                    doc.save(RefreshMode.REFRESH);
                    reservation = (Document) doc.get_Reservation();
                }
                if (contentLength > 0) {
                    attachContent(reservation, content, mime, documentPath.name());
                } else {
                    reservation.set_MimeType(mime);
                }

                CheckinType checkinType;
                if (config.versioningPolicy() == VersioningPolicy.MINOR_ON_PUT) {
                    checkinType = CheckinType.MINOR_VERSION;
                } else {
                    checkinType = config.filenet().checkinAsMajorVersion()
                            ? CheckinType.MAJOR_VERSION : CheckinType.MINOR_VERSION;
                }
                reservation.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, checkinType);
                reservation.save(RefreshMode.REFRESH);
                return toDocument(documentPath, documentPath.name(), reservation);
            }

            // Create brand-new FileNet Document and file it into parent folder
            String docClass = config.filenet().defaultDocumentClass();
            Document created = Factory.Document.createInstance(os, docClass);
            created.getProperties().putValue("DocumentTitle", documentPath.name());
            if (contentLength > 0) {
                attachContent(created, content, mime, documentPath.name());
            } else {
                // Content-less placeholder for 0-byte Windows Explorer / macOS Finder / MS Word initial PUT
                created.set_MimeType(mime);
            }
            CheckinType initialCheckin = (config.versioningPolicy() == VersioningPolicy.MINOR_ON_PUT
                    && (contentLength == 0 || heldLockToken != null))
                    ? CheckinType.MINOR_VERSION : CheckinType.MAJOR_VERSION;
            created.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, initialCheckin);
            created.save(RefreshMode.REFRESH);

            ReferentialContainmentRelationship rcr = parent.file(
                    created,
                    AutoUniqueName.NOT_AUTO_UNIQUE,
                    documentPath.name(),
                    DefineSecurityParentage.DO_NOT_DEFINE_SECURITY_PARENTAGE
            );
            rcr.save(RefreshMode.NO_REFRESH);
            return toDocument(documentPath, documentPath.name(), created);
        });
    }

    @Override
    public DavCollection createCollection(DavPrincipal principal, DavPath collectionPath) {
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
            return toCollection(collectionPath, created);
        });
    }

    @Override
    public void delete(DavPrincipal principal, DavPath path) {
        requireWritable();
        if (path.isRoot()) {
            throw DavException.forbidden("Cannot delete root folder");
        }
        if (isIgnoredJunkFile(path)) {
            return;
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
    public void copy(DavPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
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
            ContentTransfer ct = findFirstContentTransfer(srcDoc);
            if (ct != null) {
                try (InputStream in = ct.accessContentStream()) {
                    attachContent(copy, in, safeString(ct.get_ContentType(), "application/octet-stream"), destination.name());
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
                    copy,
                    AutoUniqueName.NOT_AUTO_UNIQUE,
                    destination.name(),
                    DefineSecurityParentage.DO_NOT_DEFINE_SECURITY_PARENTAGE
            );
            rcr.save(RefreshMode.NO_REFRESH);
            return null;
        });
    }

    @Override
    public void move(DavPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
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

            // Re-file into destination folder with new containment name, then remove old RCR
            ReferentialContainmentRelationship newRcr = destParent.file(
                    persistableHead,
                    AutoUniqueName.NOT_AUTO_UNIQUE,
                    destination.name(),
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
            DavPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    ) {
        requireWritable();
        return bridge.execute(principal, os -> {
            IndependentObject target = resolveFolderOrDocumentOrThrow(os, path);
            Properties props = target.getProperties();
            Map<DavPropertyName, Integer> results = new LinkedHashMap<>();
            boolean dirty = false;

            for (DavPropertyUpdate u : updates) {
                if (DavNamespaces.DAV.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 403);
                    continue;
                }
                if (config.msWdvmeEnabled() && DavNamespaces.WIN32.equals(u.name().namespaceUri())) {
                    // Windows Explorer Mini-Redirector sends PROPPATCH for Win32CreationTime/LastModifiedTime/Attributes
                    // immediately after creating a file; acknowledge with 200 OK so Explorer does not abort creation.
                    results.put(u.name(), 200);
                    continue;
                }
                if (!DavNamespaces.FILENET.equals(u.name().namespaceUri())) {
                    // Only urn:filenet:p8:props properties can be persisted on FileNet objects
                    results.put(u.name(), 403);
                    continue;
                }
                try {
                    if (u.operation() == DavPropertyUpdate.Operation.SET) {
                        props.putObjectValue(u.name().localName(), u.value());
                    } else {
                        props.putObjectValue(u.name().localName(), null);
                    }
                    results.put(u.name(), 200);
                    dirty = true;
                } catch (Exception e) {
                    LOG.warnf("Failed updating FileNet property %s on %s: %s", u.name().localName(), path, e.getMessage());
                    results.put(u.name(), 409);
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

    // --- RFC 3253 DeltaV Versioning ---

    @Override
    public DavDocument checkout(DavPrincipal principal, DavPath documentPath) {
        requireWritable();
        return bridge.execute(principal, os -> {
            Document doc = resolveDocumentOrThrow(os, documentPath);
            if (!Boolean.TRUE.equals(doc.get_IsReserved())) {
                doc.checkout(ReservationType.EXCLUSIVE, null, null, null);
                doc.save(RefreshMode.REFRESH);
            }
            Document reservation = (Document) doc.get_Reservation();
            return toDocument(documentPath, documentPath.name(), reservation != null ? reservation : doc);
        });
    }

    @Override
    public DavDocument updateReservationContent(
            DavPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    ) {
        requireWritable();
        String mime = resolveContentType(contentType, documentPath.name());
        return bridge.execute(principal, os -> {
            Document doc = resolveDocumentOrThrow(os, documentPath);
            Document reservation;
            if (Boolean.TRUE.equals(doc.get_IsReserved())) {
                reservation = (Document) doc.get_Reservation();
            } else {
                doc.checkout(ReservationType.EXCLUSIVE, null, null, null);
                doc.save(RefreshMode.REFRESH);
                reservation = (Document) doc.get_Reservation();
            }
            if (contentLength > 0) {
                attachContent(reservation, content, mime, documentPath.name());
            } else {
                reservation.set_MimeType(mime);
            }
            reservation.save(RefreshMode.REFRESH);
            return toDocument(documentPath, documentPath.name(), reservation);
        });
    }

    @Override
    public DavDocument checkin(DavPrincipal principal, DavPath documentPath, boolean majorVersion) {
        requireWritable();
        return bridge.execute(principal, os -> {
            Document doc = resolveDocumentOrThrow(os, documentPath);
            if (!Boolean.TRUE.equals(doc.get_IsReserved())) {
                throw DavException.conflict("Document is not checked out: " + documentPath);
            }
            Document reservation = (Document) doc.get_Reservation();
            CheckinType type = majorVersion ? CheckinType.MAJOR_VERSION : CheckinType.MINOR_VERSION;
            reservation.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, type);
            reservation.save(RefreshMode.REFRESH);
            return toDocument(documentPath, documentPath.name(), reservation);
        });
    }

    @Override
    public DavDocument uncheckout(DavPrincipal principal, DavPath documentPath) {
        requireWritable();
        return bridge.execute(principal, os -> {
            Document doc = resolveDocumentOrThrow(os, documentPath);
            if (!Boolean.TRUE.equals(doc.get_IsReserved())) {
                throw DavException.conflict("Document is not checked out: " + documentPath);
            }
            Document reservation = (Document) doc.get_Reservation();
            reservation.delete();
            reservation.save(RefreshMode.NO_REFRESH);
            doc.refresh();
            return toDocument(documentPath, documentPath.name(), doc);
        });
    }

    @Override
    public DavDocument promoteVersion(DavPrincipal principal, DavPath documentPath) {
        requireWritable();
        return bridge.execute(principal, os -> {
            Document doc = (Document) resolveDocumentOrThrow(os, documentPath).get_CurrentVersion();
            if (doc.get_VersionStatus() == VersionStatus.IN_PROCESS) {
                doc.promoteVersion();
                doc.save(RefreshMode.REFRESH);
            }
            return toDocument(documentPath, documentPath.name(), doc);
        });
    }

    @Override
    public List<DavVersion> listVersions(DavPrincipal principal, DavPath documentPath) {
        return bridge.execute(principal, os -> {
            Document doc = resolveDocumentOrThrow(os, documentPath);
            VersionSeries vs = doc.get_VersionSeries();
            VersionableSet versions = vs.get_Versions();
            List<DavVersion> list = new ArrayList<>();
            Iterator<?> it = versions.iterator();
            while (it.hasNext()) {
                Document v = (Document) it.next();
                int major = v.get_MajorVersionNumber() != null ? v.get_MajorVersionNumber() : 0;
                int minor = v.get_MinorVersionNumber() != null ? v.get_MinorVersionNumber() : 0;
                boolean isReservation = v.get_VersionStatus() == VersionStatus.RESERVATION;
                String label = isReservation ? "Reservation" : major + "." + minor;
                long size = v.get_ContentSize() != null ? v.get_ContentSize().longValue() : 0L;
                list.add(new DavVersion(
                        String.valueOf(v.get_Id()),
                        label,
                        major,
                        minor,
                        toInstant(v.get_DateCreated()),
                        safeString(v.get_Creator(), ""),
                        size,
                        safeString(v.get_MimeType(), "application/octet-stream"),
                        Boolean.TRUE.equals(v.get_IsCurrentVersion()),
                        isReservation
                ));
            }
            return list;
        });
    }

    // =========================================================================
    // Internal FileNet resolution & mapping helpers
    // =========================================================================

    private String toFileNetPath(DavPath davPath) {
        String root = config.filenet().rootFolder();
        if (root == null || root.isBlank() || "/".equals(root.trim())) {
            return davPath.value();
        }
        String normalizedRoot = DavPath.of(root).value();
        return davPath.isRoot() ? normalizedRoot : normalizedRoot + davPath.value();
    }

    private Optional<DavNode> resolveNode(ObjectStore os, DavPath path) {
        Optional<Folder> folder = tryFetchFolder(os, path);
        if (folder.isPresent()) {
            return Optional.of(toCollection(path, folder.get()));
        }
        if (path.isRoot()) {
            return Optional.empty();
        }
        Optional<Folder> parent = tryFetchFolder(os, path.parent());
        if (parent.isEmpty()) {
            return Optional.empty();
        }
        return findDocumentInFolder(os, parent.get(), path.name())
                .map(doc -> toDocument(path, path.name(), doc));
    }

    private IndependentObject resolveFolderOrDocumentOrThrow(ObjectStore os, DavPath path) {
        Optional<Folder> folder = tryFetchFolder(os, path);
        if (folder.isPresent()) {
            return folder.get();
        }
        return resolveDocumentOrThrow(os, path);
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
        return tryFetchFolder(os, path)
                .orElseThrow(() -> DavException.notFound("Collection not found: " + path));
    }

    private Folder fetchFolderOrConflict(ObjectStore os, DavPath path) {
        return tryFetchFolder(os, path)
                .orElseThrow(() -> DavException.conflict("Parent collection does not exist: " + path));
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
                .map(doc -> resolveCurrentVersion(os, doc));
    }

    /**
     * A FileNet Dynamic RCR's {@code Head} points to the latest <em>Released</em> (Major) version,
     * even when newer <em>In Process</em> (Minor) versions exist (e.g. from {@link VersioningPolicy#MINOR_ON_PUT}).
     * Resolve to {@code CurrentVersion} when newer Minor versions exist so WebDAV reads, ETags,
     * and follow-up saves always operate on the latest saved version.
     */
    private static Document resolveCurrentVersion(ObjectStore os, Document doc) {
        if (Boolean.TRUE.equals(doc.get_IsCurrentVersion())) {
            return doc;
        }
        Document current = (Document) doc.get_CurrentVersion();
        return current != null ? Factory.Document.fetchInstance(os, current.get_Id(), null) : doc;
    }

    private static String resolveContentType(String explicitHeader, String fileName) {
        String byExtension = mimeTypeForExtension(fileName);
        if (explicitHeader == null || explicitHeader.isBlank()) {
            return byExtension != null ? byExtension : probeOrOctetStream(fileName);
        }
        String normalizedHeader = explicitHeader.toLowerCase(Locale.ROOT).trim();
        // MS Word sends "text/xml; charset=utf-8" when uploading binary .docx/.xlsx/.pptx files over WebDAV.
        // Prefer the extension-based MIME type whenever the client sends a generic/wrong Content-Type.
        if (byExtension != null && (normalizedHeader.startsWith("text/xml")
                || normalizedHeader.startsWith("application/xml")
                || normalizedHeader.startsWith("application/octet-stream")
                || normalizedHeader.contains("msdavextprefixencoded"))) {
            return byExtension;
        }
        return explicitHeader;
    }

    private static String mimeTypeForExtension(String fileName) {
        if (fileName == null) {
            return null;
        }
        String lower = fileName.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".docx")) {
            return "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        }
        if (lower.endsWith(".xlsx")) {
            return "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
        }
        if (lower.endsWith(".pptx")) {
            return "application/vnd.openxmlformats-officedocument.presentationml.presentation";
        }
        if (lower.endsWith(".doc")) {
            return "application/msword";
        }
        if (lower.endsWith(".xls")) {
            return "application/vnd.ms-excel";
        }
        if (lower.endsWith(".ppt")) {
            return "application/vnd.ms-powerpoint";
        }
        if (lower.endsWith(".pdf")) {
            return "application/pdf";
        }
        if (lower.endsWith(".txt")) {
            return "text/plain";
        }
        if (lower.endsWith(".csv")) {
            return "text/csv";
        }
        if (lower.endsWith(".png")) {
            return "image/png";
        }
        if (lower.endsWith(".jpg") || lower.endsWith(".jpeg")) {
            return "image/jpeg";
        }
        if (lower.endsWith(".gif")) {
            return "image/gif";
        }
        if (lower.endsWith(".bmp")) {
            return "image/bmp";
        }
        if (lower.endsWith(".zip")) {
            return "application/zip";
        }
        return null;
    }

    private static String probeOrOctetStream(String fileName) {
        try {
            String probed = Files.probeContentType(Path.of(fileName));
            if (probed != null && !probed.isBlank()) {
                return probed;
            }
        } catch (Exception ignore) {
        }
        return "application/octet-stream";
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

    private static Document resolveReadableDocument(Document doc) {
        if (Boolean.TRUE.equals(doc.get_IsReserved())) {
            try {
                Document res = (Document) doc.get_Reservation();
                if (res != null && findFirstContentTransfer(res) != null) {
                    return res;
                }
            } catch (Exception ignore) {
            }
        }
        return doc;
    }

    private static ContentTransfer findFirstContentTransfer(Document doc) {
        ContentElementList elements = doc.get_ContentElements();
        if (elements == null || elements.isEmpty()) {
            return null;
        }
        Iterator<?> it = elements.iterator();
        while (it.hasNext()) {
            Object el = it.next();
            if (el instanceof ContentTransfer ct) {
                return ct;
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private static void attachContent(Document doc, InputStream stream, String mimeType, String fileName) {
        ContentElementList cel = Factory.ContentElement.createList();
        ContentTransfer ct = Factory.ContentTransfer.createInstance();
        ct.setCaptureSource(stream);
        ct.set_ContentType(mimeType);
        ct.set_RetrievalName(fileName);
        cel.add(ct);
        doc.set_ContentElements(cel);
        doc.set_MimeType(mimeType);
    }

    private DavCollection toCollection(DavPath path, Folder folder) {
        String id = String.valueOf(folder.get_Id());
        Instant created = toInstant(folder.get_DateCreated());
        Instant modified = folder.get_DateLastModified() != null ? toInstant(folder.get_DateLastModified()) : created;
        String display = path.isRoot() ? "/" : safeString(folder.get_FolderName(), path.name());
        String etag = "\"" + id + "-" + modified.toEpochMilli() + "\"";
        return new DavCollection(path, id, display, created, modified, etag, extractScalarFileNetProps(folder.getProperties()));
    }

    private DavDocument toDocument(DavPath path, String containmentName, Document doc) {
        String id = String.valueOf(doc.get_Id());
        Instant created = toInstant(doc.get_DateCreated());
        Instant modified = toInstant(doc.get_DateLastModified());
        long size = doc.get_ContentSize() != null ? doc.get_ContentSize().longValue() : 0L;
        String mime = safeString(doc.get_MimeType(), "application/octet-stream");
        int major = doc.get_MajorVersionNumber() != null ? doc.get_MajorVersionNumber() : 1;
        int minor = doc.get_MinorVersionNumber() != null ? doc.get_MinorVersionNumber() : 0;
        boolean reserved = Boolean.TRUE.equals(doc.get_IsReserved());
        String versionLabel = major + "." + minor;
        return new DavDocument(
                path,
                id,
                containmentName,
                mime,
                size,
                created,
                modified,
                buildDocumentEtag(doc),
                versionLabel,
                reserved,
                extractScalarFileNetProps(doc.getProperties())
        );
    }

    private static Map<DavPropertyName, String> extractScalarFileNetProps(Properties props) {
        Map<DavPropertyName, String> out = new LinkedHashMap<>();
        Iterator<?> it = props.iterator();
        while (it.hasNext()) {
            Property p = (Property) it.next();
            String name = p.getPropertyName();
            if (SYSTEM_SKIP_PROPS.contains(name) || p.getState() != PropertyState.VALUE) {
                continue;
            }
            try {
                Object val = p.getObjectValue();
                if (val instanceof String || val instanceof Number || val instanceof Boolean || val instanceof Date) {
                    out.put(new DavPropertyName(DavNamespaces.FILENET, name), String.valueOf(val));
                }
            } catch (Exception ignore) {
            }
        }
        return out;
    }

    private static String buildDocumentEtag(Document doc) {
        int major = doc.get_MajorVersionNumber() != null ? doc.get_MajorVersionNumber() : 0;
        int minor = doc.get_MinorVersionNumber() != null ? doc.get_MinorVersionNumber() : 0;
        long size = doc.get_ContentSize() != null ? doc.get_ContentSize().longValue() : 0L;
        return "\"" + doc.get_Id() + "-" + major + "." + minor + "-" + size + "\"";
    }

    private boolean isIgnoredJunkFile(DavPath path) {
        if (!config.ignoreOsJunkFiles() || path.isRoot()) {
            return false;
        }
        String name = path.name();
        return ".DS_Store".equals(name)
                || name.startsWith("._")
                || "Thumbs.db".equalsIgnoreCase(name)
                || "desktop.ini".equalsIgnoreCase(name);
    }

    private void requireWritable() {
        if (isReadOnly()) {
            throw DavException.forbidden("FileNet environment [" + bridge.environmentConfig().environment() + "] is read-only");
        }
    }

    private static Instant toInstant(Date d) {
        return d == null ? Instant.EPOCH : d.toInstant();
    }

    private static String safeString(String v, String fallback) {
        return (v == null || v.isBlank()) ? fallback : v;
    }
}
