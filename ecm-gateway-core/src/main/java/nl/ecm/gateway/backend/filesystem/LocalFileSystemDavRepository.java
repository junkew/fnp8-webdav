package nl.ecm.gateway.backend.filesystem;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Stream;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.json.CoreJson;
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
import nl.ecm.gateway.core.visibility.WindowsDesktopIniPolicy;

/**
 * Local Filesystem "Speeltuin" (Sandbox) {@link DavRepository} + {@link DavVersionRepository} adapter.
 *
 * <p>Stores real files and folders directly under {@code gateway.filesystem.root-dir} (default {@code ./sandbox-data})
 * while persisting custom properties, Reservations, and version history in a hidden {@code .ecm-meta/} directory
 * so developers can test WebDAV, Collabora WOPI, versioning, and visibility policies 100% locally without
 * IBM FileNet or OpenText.
 */
public class LocalFileSystemDavRepository implements DavRepository, DavVersionRepository {

    private static final String META_DIR = ".ecm-meta";
    private static final String FOLDER_POLICY_FILE = ".ecm-folder.json";

    private final GatewayConfig config;

    private final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock();
    private volatile Path rootDirOverride;
    private volatile VersioningPolicy versioningPolicyOverride;

    public LocalFileSystemDavRepository() {
        this(null);
    }

    public LocalFileSystemDavRepository(GatewayConfig config) {
        this.config = config;
    }

    public void setRootDirOverride(Path rootDir) {
        this.rootDirOverride = rootDir;
    }

    public void setVersioningPolicyOverride(VersioningPolicy policy) {
        this.versioningPolicyOverride = policy;
    }

    @Override
    public String backendName() {
        return "filesystem";
    }

    @Override
    public Set<String> aliases() {
        return Set.of("fs", "local", "sandbox");
    }

    @Override
    public boolean isReadOnly() {
        return config != null && config.filesystem().readOnly();
    }

    @Override
    public VersioningPolicy versioningPolicy() {
        VersioningPolicy override = versioningPolicyOverride;
        if (override != null) {
            return override;
        }
        return config != null ? config.versioning().policy() : VersioningPolicy.MINOR_ON_PUT;
    }

    @Override
    public Optional<DavNode> find(GatewayPrincipal principal, DavPath path) {
        if (isInternalMetaPath(path)) {
            return Optional.empty();
        }
        Path fsPath = resolveFsPath(path);
        if (!Files.exists(fsPath)) {
            return Optional.empty();
        }
        return Optional.of(toNode(path, fsPath));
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
        return DavRepository.super.findById(principal, target);
    }

    @Override
    public List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath) {
        Path dir = resolveFsPath(collectionPath);
        if (!Files.exists(dir)) {
            throw DavException.notFound("Collection not found: " + collectionPath);
        }
        if (!Files.isDirectory(dir)) {
            throw DavException.conflict("Not a collection: " + collectionPath);
        }

        List<DavNode> children = new ArrayList<>();
        try (Stream<Path> stream = Files.list(dir)) {
            for (Path child : stream.toList()) {
                String name = child.getFileName().toString();
                if (META_DIR.equals(name) || FOLDER_POLICY_FILE.equals(name)) {
                    continue;
                }
                DavPath childDavPath = collectionPath.resolve(name);
                children.add(toNode(childDavPath, child));
            }
        } catch (IOException e) {
            throw DavException.internalError("Failed listing local filesystem directory: " + collectionPath, e);
        }
        children.sort(Comparator.comparing(DavNode::path));
        return children;
    }

    @Override
    public DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath) {
        Path file = requireFile(documentPath);
        NodeMeta meta = loadOrCreateMeta(documentPath, file);
        Path activeFile = (meta.checkedOut && Files.isRegularFile(reservationFile(documentPath)))
                ? reservationFile(documentPath)
                : file;
        try {
            long size = Files.size(activeFile);
            Instant modified = Files.getLastModifiedTime(activeFile).toInstant();
            InputStream stream = Files.newInputStream(activeFile);
            return new DavContentStream(
                    stream,
                    MimeTypeResolver.resolve(meta.contentType, documentPath.name()),
                    size,
                    buildEtag(meta, size),
                    modified
            );
        } catch (IOException e) {
            throw DavException.internalError("Failed reading file content: " + documentPath, e);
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
        if (documentPath.isRoot() || isInternalMetaPath(documentPath)) {
            throw DavException.methodNotAllowed("Cannot PUT to " + documentPath);
        }
        Path parent = resolveFsPath(documentPath.parent());
        if (!Files.isDirectory(parent)) {
            throw DavException.conflict("Parent collection does not exist: " + documentPath.parent());
        }
        Path target = resolveFsPath(documentPath);
        if (Files.isDirectory(target)) {
            throw DavException.methodNotAllowed("Cannot overwrite directory with file: " + documentPath);
        }

        String mime = MimeTypeResolver.resolve(contentType, documentPath.name());
        String actor = principal != null ? principal.userId() : "anonymous";
        VersioningPolicy policy = versioningPolicy();

        try {
            boolean existed = Files.isRegularFile(target);
            if (existed) {
                NodeMeta meta = loadOrCreateMeta(documentPath, target);
                if (policy == VersioningPolicy.LOCK_BASED && meta.checkedOut) {
                    writeStream(reservationFile(documentPath), content);
                    meta.contentType = mime;
                    saveMeta(documentPath, meta);
                    return (DavDocument) toNode(documentPath, target);
                }
                writeStream(target, content);
                Files.deleteIfExists(reservationFile(documentPath));
                meta.checkedOut = false;
                meta.contentType = mime;
                if (policy == VersioningPolicy.MINOR_ON_PUT) {
                    meta.minorVersion++;
                } else {
                    meta.majorVersion++;
                    meta.minorVersion = 0;
                }
                meta.recordVersion(actor, Files.size(target), mime, Instant.now());
                saveMeta(documentPath, meta);
                return (DavDocument) toNode(documentPath, target);
            }

            writeStream(target, content);
            long size = Files.size(target);
            boolean startMinor = policy == VersioningPolicy.MINOR_ON_PUT && (size == 0 || heldLockToken != null);
            NodeMeta meta = NodeMeta.newDocument(mime, startMinor);
            meta.recordVersion(actor, size, mime, Instant.now());
            saveMeta(documentPath, meta);
            return (DavDocument) toNode(documentPath, target);
        } catch (IOException e) {
            throw DavException.internalError("Failed writing file: " + documentPath, e);
        }
    }

    @Override
    public DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            if (collectionPath.isRoot() || isInternalMetaPath(collectionPath)) {
                throw DavException.methodNotAllowed("Cannot create collection: " + collectionPath);
            }
            Path parent = resolveFsPath(collectionPath.parent());
            if (!Files.isDirectory(parent)) {
                throw DavException.conflict("Parent collection does not exist: " + collectionPath.parent());
            }
            Path target = resolveFsPath(collectionPath);
            if (Files.exists(target)) {
                throw DavException.methodNotAllowed("Resource already exists: " + collectionPath);
            }
            try {
                Files.createDirectory(target);
                saveMeta(collectionPath, NodeMeta.newCollection());
                return (DavCollection) toNode(collectionPath, target);
            } catch (IOException e) {
                throw DavException.internalError("Failed creating directory: " + collectionPath, e);
            }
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
        if (path.isRoot() || isInternalMetaPath(path)) {
            throw DavException.forbidden("Cannot delete: " + path);
        }
        Path target = resolveFsPath(path);
        if (!Files.exists(target)) {
            throw DavException.notFound("Resource not found: " + path);
        }
        try {
            deleteRecursively(target);
            Files.deleteIfExists(metaFile(path));
            Files.deleteIfExists(reservationFile(path));
        } catch (IOException e) {
            throw DavException.internalError("Failed deleting resource: " + path, e);
        }
    }

    @Override
    public void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        rwLock.writeLock().lock();
        try {
            copyLocked(principal, source, destination, overwrite);
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    private void copyLocked(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        requireWritable();
        if (source.equals(destination) || source.isAncestorOf(destination)) {
            throw DavException.forbidden("Cannot copy a resource into itself");
        }
        Path src = resolveFsPath(source);
        if (!Files.exists(src)) {
            throw DavException.notFound("Source not found: " + source);
        }
        Path destParent = resolveFsPath(destination.parent());
        if (!Files.isDirectory(destParent)) {
            throw DavException.conflict("Destination parent does not exist: " + destination.parent());
        }
        Path dest = resolveFsPath(destination);
        if (Files.exists(dest)) {
            if (!overwrite) {
                throw DavException.preconditionFailed("Destination already exists", null);
            }
            deleteLocked(destination);
        }
        try {
            copyRecursively(src, dest);
            if (Files.isRegularFile(dest)) {
                NodeMeta copyMeta = NodeMeta.newDocument(MimeTypeResolver.resolve(null, destination.name()), false);
                copyMeta.recordVersion(principal != null ? principal.userId() : "copy", Files.size(dest), copyMeta.contentType, Instant.now());
                saveMeta(destination, copyMeta);
            }
        } catch (IOException e) {
            throw DavException.internalError("Failed copying " + source + " to " + destination, e);
        }
    }

    @Override
    public void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            if (source.isRoot()) {
                throw DavException.forbidden("Cannot move root folder");
            }
            copyLocked(principal, source, destination, overwrite);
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
            Path fsPath = resolveFsPath(path);
            if (!Files.exists(fsPath)) {
                throw DavException.notFound("Resource not found: " + path);
            }
            NodeMeta meta = loadOrCreateMeta(path, fsPath);
            if (Files.isDirectory(fsPath)) {
                overlayFolderPolicyFile(fsPath, meta.customProperties);
            }
            Map<DavPropertyName, Integer> results = new LinkedHashMap<>();
            boolean touchedPolicy = false;
            for (DavPropertyUpdate u : updates) {
                if ("DAV:".equals(u.name().namespaceUri())) {
                    results.put(u.name(), 403);
                } else if (u.operation() == DavPropertyUpdate.Operation.SET) {
                    meta.customProperties.put(u.name(), u.value() == null ? "" : u.value());
                    results.put(u.name(), 200);
                    if (FolderWritePolicy.POLICY_NAMESPACE.equals(u.name().namespaceUri())) {
                        touchedPolicy = true;
                    }
                } else {
                    meta.customProperties.remove(u.name());
                    results.put(u.name(), 200);
                    if (FolderWritePolicy.POLICY_NAMESPACE.equals(u.name().namespaceUri())) {
                        touchedPolicy = true;
                    }
                }
            }
            saveMeta(path, meta);
            if (touchedPolicy && Files.isDirectory(fsPath)) {
                syncFolderPolicyFile(fsPath, FolderWritePolicy.fromProperties(meta.customProperties));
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
            Path file = requireFile(documentPath);
            NodeMeta meta = loadOrCreateMeta(documentPath, file);
            if (!meta.checkedOut) {
                try {
                    Path resFile = reservationFile(documentPath);
                    Files.createDirectories(resFile.getParent());
                    Files.copy(file, resFile, StandardCopyOption.REPLACE_EXISTING);
                    meta.checkedOut = true;
                    saveMeta(documentPath, meta);
                } catch (IOException e) {
                    throw DavException.internalError("Failed checking out file: " + documentPath, e);
                }
            }
            return (DavDocument) toNode(documentPath, file);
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
            Path file = requireFile(documentPath);
            NodeMeta meta = loadOrCreateMeta(documentPath, file);
            try {
                writeStream(reservationFile(documentPath), content);
                meta.checkedOut = true;
                meta.contentType = MimeTypeResolver.resolve(contentType, documentPath.name());
                saveMeta(documentPath, meta);
                return (DavDocument) toNode(documentPath, file);
            } catch (IOException e) {
                throw DavException.internalError("Failed updating reservation content: " + documentPath, e);
            }
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument checkin(GatewayPrincipal principal, DavPath documentPath, boolean majorVersion) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Path file = requireFile(documentPath);
            NodeMeta meta = loadOrCreateMeta(documentPath, file);
            if (!meta.checkedOut) {
                throw DavException.conflict("Document is not checked out: " + documentPath);
            }
            try {
                Path resFile = reservationFile(documentPath);
                if (Files.isRegularFile(resFile)) {
                    moveAtomically(resFile, file);
                }
                meta.checkedOut = false;
                if (majorVersion) {
                    meta.majorVersion++;
                    meta.minorVersion = 0;
                } else {
                    meta.minorVersion++;
                }
                meta.recordVersion(principal != null ? principal.userId() : "anonymous",
                        Files.size(file), meta.contentType, Instant.now());
                saveMeta(documentPath, meta);
                return (DavDocument) toNode(documentPath, file);
            } catch (IOException e) {
                throw DavException.internalError("Failed checking in file: " + documentPath, e);
            }
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument uncheckout(GatewayPrincipal principal, DavPath documentPath) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Path file = requireFile(documentPath);
            NodeMeta meta = loadOrCreateMeta(documentPath, file);
            if (!meta.checkedOut) {
                throw DavException.conflict("Document is not checked out: " + documentPath);
            }
            try {
                Files.deleteIfExists(reservationFile(documentPath));
                meta.checkedOut = false;
                saveMeta(documentPath, meta);
                return (DavDocument) toNode(documentPath, file);
            } catch (IOException e) {
                throw DavException.internalError("Failed unchecking out file: " + documentPath, e);
            }
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public DavDocument promoteVersion(GatewayPrincipal principal, DavPath documentPath) {
        rwLock.writeLock().lock();
        try {
            requireWritable();
            Path file = requireFile(documentPath);
            NodeMeta meta = loadOrCreateMeta(documentPath, file);
            if (meta.minorVersion > 0) {
                meta.majorVersion++;
                meta.minorVersion = 0;
                if (!meta.versions.isEmpty()) {
                    DavVersion last = meta.versions.get(meta.versions.size() - 1);
                    meta.versions.set(meta.versions.size() - 1, new DavVersion(
                            last.versionId(),
                            meta.majorVersion + ".0",
                            meta.majorVersion,
                            0,
                            Instant.now(),
                            last.creator(),
                            last.contentLength(),
                            last.contentType(),
                            true,
                            false
                    ));
                }
                saveMeta(documentPath, meta);
            }
            return (DavDocument) toNode(documentPath, file);
        } finally {
            rwLock.writeLock().unlock();
        }
    }

    @Override
    public List<DavVersion> listVersions(GatewayPrincipal principal, DavPath documentPath) {
        rwLock.readLock().lock();
        try {
            Path file = requireFile(documentPath);
            NodeMeta meta = loadOrCreateMeta(documentPath, file);
            List<DavVersion> result = new ArrayList<>();
            int count = meta.versions.size();
            for (int i = 0; i < count; i++) {
                DavVersion v = meta.versions.get(i);
                result.add(new DavVersion(
                        v.versionId(),
                        v.versionLabel(),
                        v.majorVersion(),
                        v.minorVersion(),
                        v.createdAt(),
                        v.creator(),
                        v.contentLength(),
                        v.contentType(),
                        i == count - 1,
                        false
                ));
            }
            if (meta.checkedOut) {
                long resSize = safeSize(reservationFile(documentPath), safeSize(file, 0L));
                result.add(new DavVersion(
                        "reservation-" + meta.id,
                        "Reservation",
                        meta.majorVersion,
                        meta.minorVersion,
                        Instant.now(),
                        principal != null ? principal.userId() : "anonymous",
                        resSize,
                        meta.contentType,
                        false,
                        true
                ));
            }
            return result;
        } finally {
            rwLock.readLock().unlock();
        }
    }

    private Path rootDir() {
        Path root = rootDirOverride != null ? rootDirOverride : Path.of(config.filesystem().rootDir());
        root = root.toAbsolutePath().normalize();
        try {
            Files.createDirectories(root);
            Files.createDirectories(root.resolve(META_DIR));
        } catch (IOException e) {
            throw DavException.internalError("Failed initializing filesystem sandbox root: " + root, e);
        }
        return root;
    }

    private Path resolveFsPath(DavPath davPath) {
        Path root = rootDir();
        if (davPath.isRoot()) {
            return root;
        }
        Path resolved = root.resolve(davPath.value().substring(1)).normalize();
        if (!resolved.startsWith(root)) {
            throw DavException.forbidden("Path traversal blocked: " + davPath);
        }
        // Reject symbolic links anywhere along the path to prevent symlink sandbox escape
        try {
            Path realRoot = root.toRealPath();
            Path cursor = root;
            for (Path segment : root.relativize(resolved)) {
                cursor = cursor.resolve(segment);
                if (Files.isSymbolicLink(cursor)) {
                    throw DavException.forbidden("Symbolic link access blocked: " + davPath);
                }
                if (Files.exists(cursor, LinkOption.NOFOLLOW_LINKS)) {
                    Path realCursor = cursor.toRealPath();
                    if (!realCursor.startsWith(realRoot)) {
                        throw DavException.forbidden("Symlink path escape blocked: " + davPath);
                    }
                }
            }
        } catch (DavException de) {
            throw de;
        } catch (IOException e) {
            throw DavException.internalError("Failed validating filesystem path: " + davPath, e);
        }
        return resolved;
    }

    private Path requireFile(DavPath path) {
        Path file = resolveFsPath(path);
        if (!Files.exists(file)) {
            throw DavException.notFound("Document not found: " + path);
        }
        if (Files.isDirectory(file)) {
            throw DavException.methodNotAllowed("Resource is a collection, not a document: " + path);
        }
        return file;
    }

    private DavNode toNode(DavPath davPath, Path fsPath) {
        NodeMeta meta = loadOrCreateMeta(davPath, fsPath);
        String display = davPath.isRoot() ? "/" : davPath.name();
        Instant created = Instant.now();
        Instant modified = created;
        try {
            BasicFileAttributes attrs = Files.readAttributes(fsPath, BasicFileAttributes.class);
            created = attrs.creationTime().toInstant();
            modified = attrs.lastModifiedTime().toInstant();
        } catch (IOException ignore) {
        }

        if (Files.isDirectory(fsPath)) {
            Map<DavPropertyName, String> props = new LinkedHashMap<>(meta.customProperties);
            overlayFolderPolicyFile(fsPath, props);
            String etag = "\"" + meta.id + "-" + modified.toEpochMilli() + "\"";
            return new DavCollection(davPath, meta.id, display, created, modified, etag, props);
        }
        Path activeFile = (meta.checkedOut && Files.isRegularFile(reservationFile(davPath)))
                ? reservationFile(davPath) : fsPath;
        long size = safeSize(activeFile, 0L);
        return new DavDocument(
                davPath,
                meta.id,
                display,
                MimeTypeResolver.resolve(meta.contentType, davPath.name()),
                size,
                created,
                modified,
                buildEtag(meta, size),
                meta.majorVersion + "." + meta.minorVersion,
                meta.checkedOut,
                meta.customProperties
        );
    }

    private Path metaFile(DavPath path) {
        String key = Base64.getUrlEncoder().withoutPadding().encodeToString(path.value().getBytes(StandardCharsets.UTF_8));
        return rootDir().resolve(META_DIR).resolve(key + ".json");
    }

    private Path reservationFile(DavPath path) {
        String key = Base64.getUrlEncoder().withoutPadding().encodeToString(path.value().getBytes(StandardCharsets.UTF_8));
        return rootDir().resolve(META_DIR).resolve(key + ".reservation");
    }

    private NodeMeta loadOrCreateMeta(DavPath path, Path fsPath) {
        Path mf = metaFile(path);
        if (Files.isRegularFile(mf)) {
            try {
                return NodeMeta.fromJson(CoreJson.parseObject(Files.readString(mf, StandardCharsets.UTF_8)));
            } catch (Exception ignore) {
            }
        }
        if (Files.isDirectory(fsPath)) {
            return NodeMeta.deterministicCollection(path);
        }
        String mime = MimeTypeResolver.resolve(null, path.name());
        NodeMeta meta = NodeMeta.deterministicDocument(path, mime);
        meta.recordVersion("filesystem", safeSize(fsPath, 0L), mime, Instant.now());
        return meta;
    }

    private void saveMeta(DavPath path, NodeMeta meta) {
        try {
            Path mf = metaFile(path);
            writeStringAtomically(mf, CoreJson.encodePrettily(meta.toJson()));
        } catch (IOException e) {
            throw DavException.internalError("Failed persisting sandbox metadata for " + path, e);
        }
    }

    private void requireWritable() {
        if (isReadOnly()) {
            throw DavException.forbidden("Filesystem sandbox backend is read-only");
        }
    }

    private static void overlayFolderPolicyFile(Path dirPath, Map<DavPropertyName, String> props) {
        Path policyFile = dirPath.resolve(FOLDER_POLICY_FILE);
        if (!Files.isRegularFile(policyFile)) {
            return;
        }
        try {
            ObjectNode obj = CoreJson.parseObject(Files.readString(policyFile, StandardCharsets.UTF_8));
            if (obj.has("allowFiles")) {
                props.put(FolderWritePolicy.PROP_ALLOW_FILES, String.valueOf(CoreJson.getBoolean(obj, "allowFiles", true)));
            } else if (obj.has("allowDocuments")) {
                props.put(FolderWritePolicy.PROP_ALLOW_FILES, String.valueOf(CoreJson.getBoolean(obj, "allowDocuments", true)));
            }
            if (obj.has("allowSubfolders")) {
                props.put(FolderWritePolicy.PROP_ALLOW_SUBFOLDERS, String.valueOf(CoreJson.getBoolean(obj, "allowSubfolders", true)));
            }
            if (obj.has("allowedExtensions")) {
                JsonNode rawExt = obj.get("allowedExtensions");
                if (rawExt instanceof ArrayNode arr) {
                    List<String> list = new ArrayList<>();
                    for (int i = 0; i < arr.size(); i++) {
                        String val = CoreJson.getStringAt(arr, i);
                        if (val != null && !val.isBlank()) {
                            list.add(val.trim());
                        }
                    }
                    props.put(FolderWritePolicy.PROP_ALLOWED_EXTENSIONS, String.join(",", list));
                } else if (rawExt != null && !rawExt.isNull()) {
                    props.put(FolderWritePolicy.PROP_ALLOWED_EXTENSIONS, rawExt.asText());
                }
            }
            if (obj.has("reason")) {
                props.put(FolderWritePolicy.PROP_REASON, CoreJson.getString(obj, "reason", ""));
            }
            if (obj.has("iconResource")) {
                props.put(WindowsDesktopIniPolicy.PROP_ICON_RESOURCE, CoreJson.getString(obj, "iconResource", ""));
            }
        } catch (Exception ignore) {
        }
    }

    private static void syncFolderPolicyFile(Path dirPath, FolderWritePolicy policy) {
        Path policyFile = dirPath.resolve(FOLDER_POLICY_FILE);
        try {
            if (!policy.isRestricted() && policy.reason().isEmpty()) {
                Files.deleteIfExists(policyFile);
                return;
            }
            ObjectNode obj = CoreJson.objectNode()
                    .put("allowFiles", policy.allowFiles())
                    .put("allowSubfolders", policy.allowSubfolders())
                    .put("reason", policy.reason());
            obj.set("allowedExtensions", CoreJson.stringArray(policy.allowedExtensions()));
            writeStringAtomically(policyFile, CoreJson.encodePrettily(obj));
        } catch (IOException e) {
            throw DavException.internalError("Failed saving " + FOLDER_POLICY_FILE + " for " + dirPath, e);
        }
    }

    private static boolean isInternalMetaPath(DavPath path) {
        return !path.isRoot() && (META_DIR.equals(path.name())
                || FOLDER_POLICY_FILE.equals(path.name())
                || path.value().startsWith("/" + META_DIR + "/")
                || path.value().equals("/" + META_DIR));
    }

    private static String buildEtag(NodeMeta meta, long size) {
        return "\"" + meta.id + "-" + meta.majorVersion + "." + meta.minorVersion
                + (meta.checkedOut ? "-res" : "") + "-" + size + "\"";
    }

    private static long safeSize(Path path, long fallback) {
        try {
            return Files.isRegularFile(path) ? Files.size(path) : fallback;
        } catch (IOException e) {
            return fallback;
        }
    }

    private static void writeStream(Path target, InputStream content) throws IOException {
        Files.createDirectories(target.getParent());
        Path tmp = target.resolveSibling("." + target.getFileName() + "." + UUID.randomUUID() + ".tmp");
        try {
            if (content == null) {
                Files.write(tmp, new byte[0]);
            } else {
                Files.copy(content, tmp, StandardCopyOption.REPLACE_EXISTING);
            }
            moveAtomically(tmp, target);
        } catch (IOException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    private static void writeStringAtomically(Path target, String text) throws IOException {
        Files.createDirectories(target.getParent());
        Path tmp = target.resolveSibling("." + target.getFileName() + "." + UUID.randomUUID() + ".tmp");
        try {
            Files.writeString(tmp, text, StandardCharsets.UTF_8);
            moveAtomically(tmp, target);
        } catch (IOException e) {
            try {
                Files.deleteIfExists(tmp);
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    private static void moveAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void deleteRecursively(Path target) throws IOException {
        if (Files.isDirectory(target)) {
            try (Stream<Path> walk = Files.walk(target)) {
                List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
                for (Path p : paths) {
                    Files.deleteIfExists(p);
                }
            }
        } else {
            Files.deleteIfExists(target);
        }
    }

    private static void copyRecursively(Path src, Path dest) throws IOException {
        if (Files.isDirectory(src)) {
            try (Stream<Path> walk = Files.walk(src)) {
                for (Path p : walk.toList()) {
                    Path rel = src.relativize(p);
                    Path target = dest.resolve(rel);
                    if (Files.isDirectory(p)) {
                        Files.createDirectories(target);
                    } else {
                        Files.createDirectories(target.getParent());
                        Files.copy(p, target, StandardCopyOption.REPLACE_EXISTING);
                    }
                }
            }
        } else {
            Files.copy(src, dest, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static final class NodeMeta {
        String id;
        String contentType;
        int majorVersion;
        int minorVersion;
        boolean checkedOut;
        final Map<DavPropertyName, String> customProperties = new LinkedHashMap<>();
        final List<DavVersion> versions = new ArrayList<>();

        static NodeMeta newCollection() {
            NodeMeta m = new NodeMeta();
            m.id = "{" + UUID.randomUUID().toString().toUpperCase() + "}";
            return m;
        }

        static NodeMeta deterministicCollection(DavPath path) {
            NodeMeta m = new NodeMeta();
            m.id = "{" + UUID.nameUUIDFromBytes(path.value().getBytes(StandardCharsets.UTF_8)).toString().toUpperCase() + "}";
            return m;
        }

        static NodeMeta deterministicDocument(DavPath path, String contentType) {
            NodeMeta m = new NodeMeta();
            m.id = "{" + UUID.nameUUIDFromBytes(path.value().getBytes(StandardCharsets.UTF_8)).toString().toUpperCase() + "}";
            m.contentType = contentType;
            m.majorVersion = 1;
            m.minorVersion = 0;
            return m;
        }

        static NodeMeta newDocument(String contentType, boolean startMinor) {
            NodeMeta m = new NodeMeta();
            m.id = "{" + UUID.randomUUID().toString().toUpperCase() + "}";
            m.contentType = contentType;
            m.majorVersion = startMinor ? 0 : 1;
            m.minorVersion = startMinor ? 1 : 0;
            return m;
        }

        void recordVersion(String creator, long size, String mime, Instant when) {
            versions.add(new DavVersion(
                    "{" + UUID.randomUUID().toString().toUpperCase() + "}",
                    majorVersion + "." + minorVersion,
                    majorVersion,
                    minorVersion,
                    when,
                    creator,
                    size,
                    mime,
                    true,
                    false
            ));
        }

        ObjectNode toJson() {
            ArrayNode propsArr = CoreJson.arrayNode();
            for (Map.Entry<DavPropertyName, String> e : customProperties.entrySet()) {
                propsArr.add(CoreJson.objectNode()
                        .put("ns", e.getKey().namespaceUri())
                        .put("name", e.getKey().localName())
                        .put("val", e.getValue()));
            }
            ArrayNode verArr = CoreJson.arrayNode();
            for (DavVersion v : versions) {
                verArr.add(CoreJson.objectNode()
                        .put("id", v.versionId())
                        .put("label", v.versionLabel())
                        .put("major", v.majorVersion())
                        .put("minor", v.minorVersion())
                        .put("createdAt", v.createdAt().toString())
                        .put("creator", v.creator())
                        .put("size", v.contentLength())
                        .put("mime", v.contentType()));
            }
            ObjectNode obj = CoreJson.objectNode()
                    .put("id", id)
                    .put("contentType", contentType)
                    .put("majorVersion", majorVersion)
                    .put("minorVersion", minorVersion)
                    .put("checkedOut", checkedOut);
            obj.set("customProperties", propsArr);
            obj.set("versions", verArr);
            return obj;
        }

        static NodeMeta fromJson(ObjectNode obj) {
            NodeMeta m = new NodeMeta();
            m.id = CoreJson.getString(obj, "id", "{" + UUID.randomUUID().toString().toUpperCase() + "}");
            m.contentType = CoreJson.getString(obj, "contentType", "application/octet-stream");
            m.majorVersion = CoreJson.getInt(obj, "majorVersion", 1);
            m.minorVersion = CoreJson.getInt(obj, "minorVersion", 0);
            m.checkedOut = CoreJson.getBoolean(obj, "checkedOut", false);
            ArrayNode props = CoreJson.getArray(obj, "customProperties");
            if (props != null) {
                for (int i = 0; i < props.size(); i++) {
                    ObjectNode p = CoreJson.getObjectAt(props, i);
                    if (p != null) {
                        m.customProperties.put(
                                new DavPropertyName(CoreJson.getString(p, "ns"), CoreJson.getString(p, "name")),
                                CoreJson.getString(p, "val", "")
                        );
                    }
                }
            }
            ArrayNode vers = CoreJson.getArray(obj, "versions");
            if (vers != null) {
                for (int i = 0; i < vers.size(); i++) {
                    ObjectNode v = CoreJson.getObjectAt(vers, i);
                    if (v != null) {
                        m.versions.add(new DavVersion(
                                CoreJson.getString(v, "id"),
                                CoreJson.getString(v, "label"),
                                CoreJson.getInt(v, "major", 1),
                                CoreJson.getInt(v, "minor", 0),
                                Instant.parse(CoreJson.getString(v, "createdAt")),
                                CoreJson.getString(v, "creator", "filesystem"),
                                CoreJson.getLong(v, "size", 0L),
                                CoreJson.getString(v, "mime", "application/octet-stream"),
                                false,
                                false
                        ));
                    }
                }
            }
            return m;
        }
    }
}
