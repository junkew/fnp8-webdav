package nl.ecm.gateway.backend.memory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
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
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DavVersionRepository;
import nl.ecm.gateway.core.service.MimeTypeResolver;

/**
 * Thread-safe in-memory {@link DavRepository} + {@link DavVersionRepository} for fast offline
 * protocol tests and local experimentation without an external ECM server.
 */
@ApplicationScoped
public class InMemoryDavRepository implements DavRepository, DavVersionRepository {

    @Inject
    GatewayConfig config;

    private final Map<DavPath, Entry> entries = new ConcurrentHashMap<>();
    private final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock();
    private volatile boolean readOnly;
    private volatile VersioningPolicy versioningPolicyOverride;

    @PostConstruct
    void init() {
        reset();
    }

    public void reset() {
        rwLock.writeLock().lock();
        try {
            entries.clear();
            entries.put(DavPath.ROOT, Entry.createCollection(DavPath.ROOT, Instant.now()));
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    public void setReadOnly(boolean readOnly) {
        this.readOnly = readOnly;
    }

    public void setVersioningPolicy(VersioningPolicy versioningPolicy) {
        this.versioningPolicyOverride = versioningPolicy;
    }

    @Override
    public String backendName() {
        return "memory";
    }

    @Override
    public Set<String> aliases() {
        return Set.of("in-memory");
    }

    @Override
    public boolean isReadOnly() {
        return readOnly;
    }

    @Override
    public VersioningPolicy versioningPolicy() {
        VersioningPolicy override = versioningPolicyOverride;
        return override != null ? override : config.versioning().policy();
    }

    @Override
    public Optional<DavNode> find(GatewayPrincipal principal, DavPath path) {
        Entry entry = entries.get(path);
        return entry == null ? Optional.empty() : Optional.of(entry.toNode());
    }

    @Override
    public Optional<DavNode> findById(GatewayPrincipal principal, String id) {
        String target = DavRepository.normalizeNodeId(id);
        if (target.isEmpty()) {
            return Optional.empty();
        }
        if ("root".equalsIgnoreCase(target)) {
            return find(principal, DavPath.ROOT);
        }
        for (Entry entry : entries.values()) {
            if (DavRepository.normalizeNodeId(entry.id).equalsIgnoreCase(target)) {
                return Optional.of(entry.toNode());
            }
        }
        return Optional.empty();
    }

    @Override
    public List<DavNode> listModifiedSince(
            GatewayPrincipal principal,
            DavPath rootPath,
            Instant since,
            int maxItems
    ) {
        DavPath scope = rootPath == null ? DavPath.ROOT : rootPath;
        int cap = Math.max(1, Math.min(maxItems, 2_000));
        List<DavNode> matched = new ArrayList<>();
        for (Entry entry : entries.values()) {
            if (!scope.isRoot() && !entry.path.equals(scope) && !scope.isAncestorOf(entry.path)) {
                continue;
            }
            if (since == null || !entry.lastModifiedAt.isBefore(since)) {
                matched.add(entry.toNode());
            }
        }
        matched.sort(Comparator.comparing(DavNode::lastModifiedAt).thenComparing(DavNode::path));
        return matched.size() > cap ? List.copyOf(matched.subList(0, cap)) : List.copyOf(matched);
    }

    @Override
    public List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath) {
        Entry parent = entries.get(collectionPath);
        if (parent == null) {
            throw DavException.notFound("Collection not found: " + collectionPath);
        }
        if (!parent.collection) {
            throw DavException.conflict("Not a collection: " + collectionPath);
        }

        List<DavNode> children = new ArrayList<>();
        for (Map.Entry<DavPath, Entry> e : entries.entrySet()) {
            DavPath p = e.getKey();
            if (!p.isRoot() && p.parent().equals(collectionPath)) {
                children.add(e.getValue().toNode());
            }
        }
        children.sort(Comparator.comparing(DavNode::path));
        return children;
    }

    @Override
    public DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath) {
        Entry entry = requireDocument(documentPath);
        byte[] bytes = entry.activeBytes();
        return new DavContentStream(
                new ByteArrayInputStream(bytes),
                entry.contentType,
                bytes.length,
                entry.etag(),
                entry.lastModifiedAt
        );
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
        rwLock.writeLock().lock();
        try {
            return putDocumentLocked(principal, documentPath, content, contentLength, contentType, heldLockToken);
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    private DavDocument putDocumentLocked(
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
        Entry parent = entries.get(documentPath.parent());
        if (parent == null || !parent.collection) {
            throw DavException.conflict("Parent collection does not exist: " + documentPath.parent());
        }

        byte[] data = readAllBytes(content);
        String mime = MimeTypeResolver.resolve(contentType, documentPath.name());
        Instant now = Instant.now();
        String actor = principal != null ? principal.userId() : "anonymous";
        VersioningPolicy policy = versioningPolicy();

        Entry existing = entries.get(documentPath);
        if (existing != null) {
            if (existing.collection) {
                throw DavException.methodNotAllowed("Cannot overwrite collection with document: " + documentPath);
            }
            if (policy == VersioningPolicy.LOCK_BASED && existing.checkedOut) {
                existing.reservationBytes = data;
                existing.contentType = mime;
                existing.lastModifiedAt = now;
            } else if (policy == VersioningPolicy.MINOR_ON_PUT) {
                existing.bytes = data;
                existing.contentType = mime;
                existing.lastModifiedAt = now;
                existing.minorVersion++;
                existing.checkedOut = false;
                existing.reservationBytes = null;
                existing.recordVersion(actor, now);
            } else {
                existing.bytes = data;
                existing.contentType = mime;
                existing.lastModifiedAt = now;
                existing.majorVersion++;
                existing.minorVersion = 0;
                existing.checkedOut = false;
                existing.reservationBytes = null;
                existing.recordVersion(actor, now);
            }
            return (DavDocument) existing.toNode();
        }

        boolean startMinor = policy == VersioningPolicy.MINOR_ON_PUT
                && (data.length == 0 || heldLockToken != null);
        Entry created = Entry.document(documentPath, data, mime, actor, now, startMinor);
        entries.put(documentPath, created);
        return (DavDocument) created.toNode();
    }

    @Override
    public DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            if (collectionPath.isRoot() || entries.containsKey(collectionPath)) {
                throw DavException.methodNotAllowed("Resource already exists: " + collectionPath);
            }
            Entry parent = entries.get(collectionPath.parent());
            if (parent == null || !parent.collection) {
                throw DavException.conflict("Parent collection does not exist: " + collectionPath.parent());
            }
            Entry col = Entry.createCollection(collectionPath, Instant.now());
            entries.put(collectionPath, col);
            return (DavCollection) col.toNode();
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public void delete(GatewayPrincipal principal, DavPath path) {
        rwLock.writeLock().lock();
        try {
            deleteLocked(path);
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    private void deleteLocked(DavPath path) {
        requireWritable();
        if (path.isRoot()) {
            throw DavException.forbidden("Cannot delete root collection");
        }
        if (!entries.containsKey(path)) {
            throw DavException.notFound("Resource not found: " + path);
        }
        List<DavPath> toRemove = new ArrayList<>();
        for (DavPath p : entries.keySet()) {
            if (p.equals(path) || path.isAncestorOf(p)) {
                toRemove.add(p);
            }
        }
        toRemove.forEach(entries::remove);
    }

    @Override
    public void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        rwLock.writeLock().lock();
        try {
            copyLocked(source, destination, overwrite);
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    private void copyLocked(DavPath source, DavPath destination, boolean overwrite) {
        copyLocked(source, destination, overwrite, false);
    }

    private void copyLocked(DavPath source, DavPath destination, boolean overwrite, boolean preserveIdentity) {
        requireWritable();
        Entry src = entries.get(source);
        if (src == null) {
            throw DavException.notFound("Source not found: " + source);
        }
        if (source.equals(destination) || source.isAncestorOf(destination)) {
            throw DavException.forbidden("Cannot copy a resource into itself");
        }
        Entry destParent = entries.get(destination.parent());
        if (destParent == null || !destParent.collection) {
            throw DavException.conflict("Destination parent does not exist: " + destination.parent());
        }
        if (entries.containsKey(destination)) {
            if (!overwrite) {
                throw DavException.preconditionFailed("Destination already exists", null);
            }
            deleteLocked(destination);
        }

        List<DavPath> subtree = entries.keySet().stream()
                .filter(p -> p.equals(source) || source.isAncestorOf(p))
                .sorted()
                .toList();

        for (DavPath p : subtree) {
            DavPath mapped = remapPath(p, source, destination);
            entries.put(mapped, entries.get(p).copyTo(mapped, preserveIdentity));
        }
    }

    @Override
    public void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            if (source.isRoot()) {
                throw DavException.forbidden("Cannot move root collection");
            }
            copyLocked(source, destination, overwrite, true);
            deleteLocked(source);
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public Map<DavPropertyName, Integer> updateProperties(
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    ) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Entry entry = entries.get(path);
            if (entry == null) {
                throw DavException.notFound("Resource not found: " + path);
            }

            Map<DavPropertyName, Integer> results = new LinkedHashMap<>();
            for (DavPropertyUpdate u : updates) {
                if ("DAV:".equals(u.name().namespaceUri())) {
                    results.put(u.name(), 403);
                } else if (u.operation() == DavPropertyUpdate.Operation.SET) {
                    entry.customProperties.put(u.name(), u.value() == null ? "" : u.value());
                    entry.lastModifiedAt = Instant.now();
                    results.put(u.name(), 200);
                } else {
                    entry.customProperties.remove(u.name());
                    entry.lastModifiedAt = Instant.now();
                    results.put(u.name(), 200);
                }
            }
            return results;
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument checkout(GatewayPrincipal principal, DavPath documentPath) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Entry entry = requireDocument(documentPath);
            if (!entry.checkedOut) {
                entry.checkedOut = true;
                entry.reservationBytes = entry.bytes.clone();
                entry.lastModifiedAt = Instant.now();
            }
            return (DavDocument) entry.toNode();
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument updateReservationContent(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    ) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Entry entry = requireDocument(documentPath);
            byte[] data = readAllBytes(content);
            if (!entry.checkedOut) {
                entry.checkedOut = true;
            }
            entry.reservationBytes = data;
            entry.contentType = MimeTypeResolver.resolve(contentType, documentPath.name());
            entry.lastModifiedAt = Instant.now();
            return (DavDocument) entry.toNode();
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument checkin(GatewayPrincipal principal, DavPath documentPath, boolean majorVersion) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Entry entry = requireDocument(documentPath);
            if (!entry.checkedOut) {
                throw DavException.conflict("Document is not checked out: " + documentPath);
            }
            if (entry.reservationBytes != null) {
                entry.bytes = entry.reservationBytes;
                entry.reservationBytes = null;
            }
            entry.checkedOut = false;
            if (majorVersion) {
                entry.majorVersion++;
                entry.minorVersion = 0;
            } else {
                entry.minorVersion++;
            }
            Instant now = Instant.now();
            entry.lastModifiedAt = now;
            entry.recordVersion(principal != null ? principal.userId() : "anonymous", now);
            return (DavDocument) entry.toNode();
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument uncheckout(GatewayPrincipal principal, DavPath documentPath) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Entry entry = requireDocument(documentPath);
            if (!entry.checkedOut) {
                throw DavException.conflict("Document is not checked out: " + documentPath);
            }
            entry.checkedOut = false;
            entry.reservationBytes = null;
            entry.lastModifiedAt = Instant.now();
            return (DavDocument) entry.toNode();
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument promoteVersion(GatewayPrincipal principal, DavPath documentPath) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Entry entry = requireDocument(documentPath);
            if (entry.minorVersion > 0) {
                entry.majorVersion++;
                entry.minorVersion = 0;
                Instant now = Instant.now();
                entry.lastModifiedAt = now;
                if (!entry.versions.isEmpty()) {
                    DavVersion last = entry.versions.get(entry.versions.size() - 1);
                    entry.versions.set(entry.versions.size() - 1, new DavVersion(
                            last.versionId(),
                            entry.majorVersion + ".0",
                            entry.majorVersion,
                            0,
                            now,
                            last.creator(),
                            last.contentLength(),
                            last.contentType(),
                            true,
                            false
                    ));
                }
            }
            return (DavDocument) entry.toNode();
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public List<DavVersion> listVersions(GatewayPrincipal principal, DavPath documentPath) {
        rwLock.readLock().lock();
        try {
            Entry entry = requireDocument(documentPath);
            List<DavVersion> result = new ArrayList<>();
            int count = entry.versions.size();
            for (int i = 0; i < count; i++) {
                DavVersion v = entry.versions.get(i);
                boolean isCurrent = (i == count - 1);
                result.add(new DavVersion(
                        v.versionId(),
                        v.versionLabel(),
                        v.majorVersion(),
                        v.minorVersion(),
                        v.createdAt(),
                        v.creator(),
                        v.contentLength(),
                        v.contentType(),
                        isCurrent,
                        false
                ));
            }
            if (entry.checkedOut) {
                byte[] resBytes = entry.activeBytes();
                result.add(new DavVersion(
                        "reservation-" + entry.id,
                        "Reservation",
                        entry.majorVersion,
                        entry.minorVersion,
                        entry.lastModifiedAt,
                        principal != null ? principal.userId() : "anonymous",
                        resBytes.length,
                        entry.contentType,
                        false,
                        true
                ));
            }
            return result;
        } finally {
            rwLock.readLock().unlock();
        }
    }

    private void requireWritable() {
        if (readOnly) {
            throw DavException.forbidden("Backend '" + backendName() + "' is read-only");
        }
    }

    private Entry requireDocument(DavPath path) {
        Entry entry = entries.get(path);
        if (entry == null) {
            throw DavException.notFound("Document not found: " + path);
        }
        if (entry.collection) {
            throw DavException.methodNotAllowed("Resource is a collection, not a document: " + path);
        }
        return entry;
    }

    private static DavPath remapPath(DavPath path, DavPath oldRoot, DavPath newRoot) {
        if (path.equals(oldRoot)) {
            return newRoot;
        }
        String suffix = path.value().substring(oldRoot.value().length());
        return DavPath.of(newRoot.value() + suffix);
    }

    private static byte[] readAllBytes(InputStream in) {
        if (in == null) {
            return new byte[0];
        }
        try {
            return in.readAllBytes();
        } catch (IOException e) {
            throw DavException.internalError("Failed to read request body", e);
        }
    }

    private static final class Entry {
        final String id;
        final DavPath path;
        final boolean collection;
        final Instant createdAt;
        Instant lastModifiedAt;
        String contentType;
        byte[] bytes;
        byte[] reservationBytes;
        int majorVersion;
        int minorVersion;
        boolean checkedOut;
        final Map<DavPropertyName, String> customProperties = new LinkedHashMap<>();
        final List<DavVersion> versions = new ArrayList<>();

        private Entry(String id, DavPath path, boolean collection, Instant createdAt) {
            this.id = id;
            this.path = path;
            this.collection = collection;
            this.createdAt = createdAt;
            this.lastModifiedAt = createdAt;
        }

        static Entry createCollection(DavPath path, Instant now) {
            return new Entry("{" + UUID.randomUUID().toString().toUpperCase() + "}", path, true, now);
        }

        static Entry document(DavPath path, byte[] data, String contentType, String creator, Instant now, boolean startMinor) {
            Entry e = new Entry("{" + UUID.randomUUID().toString().toUpperCase() + "}", path, false, now);
            e.bytes = data;
            e.contentType = contentType;
            e.majorVersion = startMinor ? 0 : 1;
            e.minorVersion = startMinor ? 1 : 0;
            e.recordVersion(creator, now);
            return e;
        }

        void recordVersion(String creator, Instant when) {
            versions.add(new DavVersion(
                    "{" + UUID.randomUUID().toString().toUpperCase() + "}",
                    majorVersion + "." + minorVersion,
                    majorVersion,
                    minorVersion,
                    when,
                    creator,
                    bytes.length,
                    contentType,
                    true,
                    false
            ));
        }

        byte[] activeBytes() {
            return checkedOut && reservationBytes != null ? reservationBytes : bytes;
        }

        String etag() {
            if (collection) {
                return "\"" + id + "-" + lastModifiedAt.toEpochMilli() + "\"";
            }
            return "\"" + id + "-" + majorVersion + "." + minorVersion
                    + (checkedOut ? "-res" : "") + "-" + activeBytes().length + "\"";
        }

        DavNode toNode() {
            String display = path.isRoot() ? "/" : path.name();
            if (collection) {
                return new DavCollection(path, id, display, createdAt, lastModifiedAt, etag(), customProperties);
            }
            byte[] active = activeBytes();
            return new DavDocument(
                    path,
                    id,
                    display,
                    contentType,
                    active.length,
                    createdAt,
                    lastModifiedAt,
                    etag(),
                    majorVersion + "." + minorVersion,
                    checkedOut,
                    customProperties
            );
        }

        Entry copyTo(DavPath targetPath, boolean preserveIdentity) {
            Instant now = Instant.now();
            String targetId = preserveIdentity ? this.id : "{" + UUID.randomUUID().toString().toUpperCase() + "}";
            Entry copy = new Entry(targetId, targetPath, collection, preserveIdentity ? this.createdAt : now);
            copy.lastModifiedAt = now;
            copy.contentType = this.contentType;
            copy.bytes = this.bytes == null ? null : this.bytes.clone();
            copy.reservationBytes = preserveIdentity && this.reservationBytes != null ? this.reservationBytes.clone() : null;
            copy.majorVersion = this.majorVersion;
            copy.minorVersion = this.minorVersion;
            copy.checkedOut = preserveIdentity && this.checkedOut;
            copy.customProperties.putAll(this.customProperties);
            if (preserveIdentity) {
                copy.versions.addAll(this.versions);
            } else if (!collection) {
                copy.recordVersion("copy", now);
            }
            return copy;
        }
    }
}
