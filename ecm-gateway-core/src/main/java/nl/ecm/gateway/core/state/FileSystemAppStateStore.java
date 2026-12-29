package nl.ecm.gateway.core.state;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantReadWriteLock;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.json.CoreJson;
import nl.ecm.gateway.core.rbac.DefaultRoleCatalog;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;

/**
 * Local filesystem JSON implementation of {@link AppStateStore} for instant zero-database local
 * development and automated testing.
 *
 * <p>Persists {@code roles.json}, {@code acls.json}, {@code favorites/<hash>.json}, and
 * {@code subscriptions/<hash>.json} atomically under {@code gateway.state.filesystem-dir}.
 */
public class FileSystemAppStateStore implements AppStateStore {

    private final GatewayConfig config;

    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private volatile Path rootDirOverride;

    public FileSystemAppStateStore() {
        this(null);
    }

    public FileSystemAppStateStore(GatewayConfig config) {
        this.config = config;
    }

    public void setRootDirOverride(Path override) {
        this.rootDirOverride = override;
    }

    @Override
    public String backendName() {
        return "filesystem";
    }

    @Override
    public Set<String> aliases() {
        return Set.of("fs", "local", "file");
    }

    @Override
    public List<RoleDefinition> listRoles() {
        lock.readLock().lock();
        try {
            Map<String, RoleDefinition> roles = readRolesInternal();
            return List.copyOf(roles.values());
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public Optional<RoleDefinition> findRole(String roleId) {
        if (roleId == null || roleId.isBlank()) {
            return Optional.empty();
        }
        lock.readLock().lock();
        try {
            return Optional.ofNullable(readRolesInternal().get(roleId.trim()));
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public RoleDefinition saveRole(RoleDefinition role) {
        lock.writeLock().lock();
        try {
            Map<String, RoleDefinition> roles = readRolesInternal();
            roles.put(role.roleId(), role);
            writeRolesInternal(roles);
            return role;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public boolean deleteRole(String roleId) {
        if (roleId == null || roleId.isBlank()) {
            return false;
        }
        lock.writeLock().lock();
        try {
            Map<String, RoleDefinition> roles = readRolesInternal();
            RoleDefinition removed = roles.remove(roleId.trim());
            if (removed != null) {
                writeRolesInternal(roles);
                return true;
            }
            return false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public void resetDefaultRoles() {
        lock.writeLock().lock();
        try {
            Map<String, RoleDefinition> defaults = new LinkedHashMap<>();
            for (RoleDefinition role : DefaultRoleCatalog.defaults()) {
                defaults.put(role.roleId(), role);
            }
            writeRolesInternal(defaults);
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public Optional<NodeAcl> findNodeAcl(DavPath path) {
        if (path == null) {
            return Optional.empty();
        }
        lock.readLock().lock();
        try {
            return Optional.ofNullable(readAclsInternal().get(path.value()));
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public Map<DavPath, NodeAcl> findNodeAcls(List<DavPath> paths) {
        if (paths == null || paths.isEmpty()) {
            return Map.of();
        }
        lock.readLock().lock();
        try {
            Map<String, NodeAcl> all = readAclsInternal();
            Map<DavPath, NodeAcl> out = new LinkedHashMap<>();
            for (DavPath p : paths) {
                if (p != null) {
                    NodeAcl found = all.get(p.value());
                    if (found != null) {
                        out.put(p, found);
                    }
                }
            }
            return Map.copyOf(out);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public List<NodeAcl> listNodeAcls() {
        lock.readLock().lock();
        try {
            List<NodeAcl> list = new ArrayList<>(readAclsInternal().values());
            list.sort(Comparator.comparing(a -> a.path().value()));
            return List.copyOf(list);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public NodeAcl saveNodeAcl(NodeAcl acl) {
        lock.writeLock().lock();
        try {
            Map<String, NodeAcl> acls = readAclsInternal();
            acls.put(acl.path().value(), acl);
            writeAclsInternal(acls);
            return acl;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public void deleteNodeAcl(DavPath path) {
        if (path == null) {
            return;
        }
        lock.writeLock().lock();
        try {
            Map<String, NodeAcl> acls = readAclsInternal();
            if (acls.remove(path.value()) != null) {
                writeAclsInternal(acls);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public List<UserFavorite> listFavorites(String userId) {
        if (userId == null || userId.isBlank()) {
            return List.of();
        }
        lock.readLock().lock();
        try {
            return List.copyOf(readFavoritesInternal(userId).values());
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public UserFavorite saveFavorite(UserFavorite favorite) {
        lock.writeLock().lock();
        try {
            Map<String, UserFavorite> favs = readFavoritesInternal(favorite.userId());
            favs.put(favorite.nodePath(), favorite);
            writeFavoritesInternal(favorite.userId(), favs);
            return favorite;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public boolean removeFavorite(String userId, String nodePath) {
        if (userId == null || userId.isBlank() || nodePath == null || nodePath.isBlank()) {
            return false;
        }
        lock.writeLock().lock();
        try {
            Map<String, UserFavorite> favs = readFavoritesInternal(userId);
            if (favs.remove(DavPath.of(nodePath).value()) != null || favs.remove(nodePath.trim()) != null) {
                writeFavoritesInternal(userId, favs);
                return true;
            }
            return false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public List<UserSubscription> listSubscriptions(String userId) {
        if (userId == null || userId.isBlank()) {
            return List.of();
        }
        lock.readLock().lock();
        try {
            return List.copyOf(readSubscriptionsInternal(userId).values());
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public UserSubscription saveSubscription(UserSubscription subscription) {
        lock.writeLock().lock();
        try {
            Map<String, UserSubscription> subs = readSubscriptionsInternal(subscription.userId());
            subs.put(subscription.nodePath(), subscription);
            writeSubscriptionsInternal(subscription.userId(), subs);
            return subscription;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public boolean removeSubscription(String userId, String nodePath) {
        if (userId == null || userId.isBlank() || nodePath == null || nodePath.isBlank()) {
            return false;
        }
        lock.writeLock().lock();
        try {
            Map<String, UserSubscription> subs = readSubscriptionsInternal(userId);
            if (subs.remove(DavPath.of(nodePath).value()) != null || subs.remove(nodePath.trim()) != null) {
                writeSubscriptionsInternal(userId, subs);
                return true;
            }
            return false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public Map<String, String> findNodeMetadata(DavPath path) {
        if (path == null) {
            return Map.of();
        }
        lock.readLock().lock();
        try {
            Map<String, Map<String, String>> all = readNodeMetadataInternal();
            Map<String, String> entry = all.get(path.value());
            return entry == null ? Map.of() : Map.copyOf(entry);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public Map<DavPath, Map<String, String>> findNodeMetadataBatch(List<DavPath> paths) {
        if (paths == null || paths.isEmpty()) {
            return Map.of();
        }
        lock.readLock().lock();
        try {
            Map<String, Map<String, String>> all = readNodeMetadataInternal();
            Map<DavPath, Map<String, String>> out = new LinkedHashMap<>();
            for (DavPath p : paths) {
                if (p != null) {
                    Map<String, String> found = all.get(p.value());
                    if (found != null && !found.isEmpty()) {
                        out.put(p, Map.copyOf(found));
                    }
                }
            }
            return Map.copyOf(out);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public void moveNodeMetadata(DavPath source, DavPath destination) {
        if (source == null || destination == null || source.equals(destination) || source.isRoot()) {
            return;
        }
        lock.writeLock().lock();
        try {
            Map<String, Map<String, String>> all = readNodeMetadataInternal();
            String src = source.value();
            String dst = destination.value();
            String srcPrefix = src + "/";
            String dstPrefix = dst + "/";

            Map<String, Map<String, String>> toMove = new LinkedHashMap<>();
            for (Map.Entry<String, Map<String, String>> e : all.entrySet()) {
                String key = e.getKey();
                if (key.equals(src)) {
                    toMove.put(dst, e.getValue());
                } else if (key.startsWith(srcPrefix)) {
                    toMove.put(dst + key.substring(src.length()), e.getValue());
                }
            }
            if (toMove.isEmpty()) {
                return;
            }
            all.entrySet().removeIf(e -> e.getKey().equals(src) || e.getKey().startsWith(srcPrefix)
                    || e.getKey().equals(dst) || e.getKey().startsWith(dstPrefix));
            all.putAll(toMove);
            writeNodeMetadataInternal(all);
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public void saveNodeMetadata(DavPath path, Map<String, String> properties) {
        if (path == null) {
            return;
        }
        lock.writeLock().lock();
        try {
            Map<String, Map<String, String>> all = readNodeMetadataInternal();
            if (properties == null || properties.isEmpty()) {
                all.remove(path.value());
            } else {
                all.put(path.value(), new LinkedHashMap<>(properties));
            }
            writeNodeMetadataInternal(all);
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public void deleteNodeMetadata(DavPath path) {
        if (path == null) {
            return;
        }
        lock.writeLock().lock();
        try {
            Map<String, Map<String, String>> all = readNodeMetadataInternal();
            String prefix = path.value();
            boolean changed = all.remove(prefix) != null;
            if (!"/".equals(prefix)) {
                String childPrefix = prefix + "/";
                changed |= all.entrySet().removeIf(e -> e.getKey().startsWith(childPrefix));
            }
            if (changed) {
                writeNodeMetadataInternal(all);
            }
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public List<DepartmentScope> listDepartmentScopes() {
        lock.readLock().lock();
        try {
            List<DepartmentScope> list = new ArrayList<>(readScopesInternal().values());
            list.sort(Comparator.comparing(s -> s.label().toLowerCase(Locale.ROOT)));
            return List.copyOf(list);
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public DepartmentScope saveDepartmentScope(DepartmentScope scope) {
        lock.writeLock().lock();
        try {
            Map<String, DepartmentScope> scopes = readScopesInternal();
            scopes.put(scope.scopeId(), scope);
            writeScopesInternal(scopes);
            return scope;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public boolean deleteDepartmentScope(String scopeId) {
        if (scopeId == null || scopeId.isBlank()) {
            return false;
        }
        lock.writeLock().lock();
        try {
            Map<String, DepartmentScope> scopes = readScopesInternal();
            if (scopes.remove(scopeId.trim().toLowerCase(Locale.ROOT)) != null
                    || scopes.remove(scopeId.trim()) != null) {
                writeScopesInternal(scopes);
                return true;
            }
            return false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public void appendAclAudit(AclAuditEntry entry) {
        if (entry == null) {
            return;
        }
        lock.writeLock().lock();
        try {
            List<AclAuditEntry> all = new ArrayList<>(readAuditInternal());
            all.add(0, entry);
            // Keep up to 1,000 most recent entries in local filesystem dev mode
            if (all.size() > 1000) {
                all = new ArrayList<>(all.subList(0, 1000));
            }
            ArrayNode arr = CoreJson.arrayNode();
            for (AclAuditEntry e : all) {
                arr.add(e.toJson());
            }
            writeAtomic(rootDir().resolve("acl-audit.json"), CoreJson.encodePrettily(arr));
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public List<AclAuditEntry> listAclAudit(String pathPrefix, String actor, int limit) {
        int max = Math.max(1, Math.min(limit <= 0 ? 100 : limit, 500));
        String normPath = pathPrefix == null ? "" : pathPrefix.trim();
        String normActor = actor == null ? "" : actor.trim().toLowerCase(Locale.ROOT);
        lock.readLock().lock();
        try {
            List<AclAuditEntry> out = new ArrayList<>();
            for (AclAuditEntry e : readAuditInternal()) {
                if (!normPath.isEmpty() && !"/".equals(normPath)
                        && !e.path().equals(normPath) && !e.path().startsWith(normPath + "/")) {
                    continue;
                }
                if (!normActor.isEmpty() && !e.actor().toLowerCase(Locale.ROOT).contains(normActor)) {
                    continue;
                }
                out.add(e);
                if (out.size() >= max) {
                    break;
                }
            }
            return List.copyOf(out);
        } finally {
            lock.readLock().unlock();
        }
    }

    private List<AclAuditEntry> readAuditInternal() {
        Path file = rootDir().resolve("acl-audit.json");
        List<AclAuditEntry> list = new ArrayList<>();
        if (!Files.isRegularFile(file)) {
            return list;
        }
        ArrayNode arr = readJsonArray(file);
        for (int i = 0; i < arr.size(); i++) {
            ObjectNode obj = CoreJson.getObjectAt(arr, i);
            if (obj != null) {
                list.add(AclAuditEntry.fromJson(obj));
            }
        }
        return list;
    }

    @Override
    public void saveStagedTempFile(StagedTempFile file) {
        if (file == null) {
            return;
        }
        lock.writeLock().lock();
        try {
            Path dir = rootDir().resolve("temp-staging");
            Files.createDirectories(dir);
            String key = hashKey(file.path());
            Path metaFile = dir.resolve(key + ".json");
            Path dataFile = dir.resolve(key + ".bin");
            Files.write(dataFile, file.content());
            ObjectNode meta = CoreJson.objectNode()
                    .put("path", file.path())
                    .put("ownerUser", file.ownerUser())
                    .put("contentType", file.contentType())
                    .put("backupOfPath", file.backupOfPath())
                    .put("etag", file.etag())
                    .put("createdAt", file.createdAt().toString())
                    .put("updatedAt", file.updatedAt().toString())
                    .put("expiresAt", file.expiresAt().toString());
            writeAtomic(metaFile, CoreJson.encode(meta));
        } catch (IOException e) {
            throw new IllegalStateException("Failed writing staged temp file " + file.path(), e);
        } finally {
            lock.writeLock().unlock();
        }
    }

    @Override
    public Optional<StagedTempFile> findStagedTempFile(DavPath path) {
        if (path == null) {
            return Optional.empty();
        }
        lock.readLock().lock();
        try {
            Path dir = rootDir().resolve("temp-staging");
            String key = hashKey(path.value());
            Path metaFile = dir.resolve(key + ".json");
            Path dataFile = dir.resolve(key + ".bin");
            if (!Files.isRegularFile(metaFile)) {
                return Optional.empty();
            }
            ObjectNode meta = CoreJson.parseObject(Files.readString(metaFile, StandardCharsets.UTF_8));
            Instant expiresAt = Instant.parse(CoreJson.getString(meta, "expiresAt"));
            if (expiresAt.isBefore(Instant.now())) {
                return Optional.empty();
            }
            byte[] bytes = Files.isRegularFile(dataFile) ? Files.readAllBytes(dataFile) : new byte[0];
            return Optional.of(new StagedTempFile(
                    CoreJson.getString(meta, "path", path.value()),
                    CoreJson.getString(meta, "ownerUser", ""),
                    CoreJson.getString(meta, "contentType", "application/octet-stream"),
                    bytes,
                    CoreJson.getString(meta, "backupOfPath"),
                    CoreJson.getString(meta, "etag", ""),
                    Instant.parse(CoreJson.getString(meta, "createdAt")),
                    Instant.parse(CoreJson.getString(meta, "updatedAt")),
                    expiresAt
            ));
        } catch (Exception e) {
            return Optional.empty();
        } finally {
            lock.readLock().unlock();
        }
    }

    @Override
    public boolean deleteStagedTempFile(DavPath path) {
        if (path == null) {
            return false;
        }
        lock.writeLock().lock();
        try {
            Path dir = rootDir().resolve("temp-staging");
            String key = hashKey(path.value());
            boolean deletedMeta = Files.deleteIfExists(dir.resolve(key + ".json"));
            boolean deletedData = Files.deleteIfExists(dir.resolve(key + ".bin"));
            return deletedMeta || deletedData;
        } catch (IOException e) {
            return false;
        } finally {
            lock.writeLock().unlock();
        }
    }

    private Map<String, DepartmentScope> readScopesInternal() {
        Path file = rootDir().resolve("scopes.json");
        Map<String, DepartmentScope> map = new LinkedHashMap<>();
        if (!Files.isRegularFile(file)) {
            return map;
        }
        ArrayNode arr = readJsonArray(file);
        for (int i = 0; i < arr.size(); i++) {
            ObjectNode obj = CoreJson.getObjectAt(arr, i);
            if (obj != null) {
                DepartmentScope s = DepartmentScope.fromJson(obj);
                map.put(s.scopeId(), s);
            }
        }
        return map;
    }

    private void writeScopesInternal(Map<String, DepartmentScope> scopes) {
        ArrayNode arr = CoreJson.arrayNode();
        for (DepartmentScope s : scopes.values()) {
            arr.add(s.toJson());
        }
        writeAtomic(rootDir().resolve("scopes.json"), CoreJson.encodePrettily(arr));
    }

    private Map<String, Map<String, String>> readNodeMetadataInternal() {
        Path file = rootDir().resolve("node-metadata.json");
        Map<String, Map<String, String>> map = new LinkedHashMap<>();
        if (!Files.isRegularFile(file)) {
            return map;
        }
        try {
            String raw = Files.readString(file, StandardCharsets.UTF_8).trim();
            if (raw.isEmpty()) {
                return map;
            }
            ObjectNode root = CoreJson.parseObject(raw);
            Iterator<String> pathIt = root.fieldNames();
            while (pathIt.hasNext()) {
                String pathKey = pathIt.next();
                ObjectNode propsObj = CoreJson.getObject(root, pathKey);
                if (propsObj != null) {
                    Map<String, String> props = new LinkedHashMap<>();
                    Iterator<String> keyIt = propsObj.fieldNames();
                    while (keyIt.hasNext()) {
                        String k = keyIt.next();
                        String v = CoreJson.getString(propsObj, k);
                        if (v != null) {
                            props.put(k, v);
                        }
                    }
                    map.put(pathKey, props);
                }
            }
        } catch (Exception ignored) {
        }
        return map;
    }

    private void writeNodeMetadataInternal(Map<String, Map<String, String>> map) {
        ObjectNode root = CoreJson.objectNode();
        for (Map.Entry<String, Map<String, String>> entry : map.entrySet()) {
            ObjectNode obj = CoreJson.objectNode();
            for (Map.Entry<String, String> prop : entry.getValue().entrySet()) {
                obj.put(prop.getKey(), prop.getValue());
            }
            root.set(entry.getKey(), obj);
        }
        writeAtomic(rootDir().resolve("node-metadata.json"), CoreJson.encodePrettily(root));
    }

    private Path rootDir() {
        if (rootDirOverride != null) {
            return rootDirOverride;
        }
        String configured = config != null && config.state() != null && config.state().filesystemDir() != null
                ? config.state().filesystemDir()
                : "./sandbox-state";
        return Path.of(configured).toAbsolutePath().normalize();
    }

    private Map<String, RoleDefinition> readRolesInternal() {
        Path file = rootDir().resolve("roles.json");
        Map<String, RoleDefinition> map = new LinkedHashMap<>();
        if (!Files.isRegularFile(file)) {
            for (RoleDefinition def : DefaultRoleCatalog.defaults()) {
                map.put(def.roleId(), def);
            }
            return map;
        }
        ArrayNode arr = readJsonArray(file);
        for (int i = 0; i < arr.size(); i++) {
            ObjectNode obj = CoreJson.getObjectAt(arr, i);
            if (obj != null) {
                RoleDefinition role = RoleDefinition.fromJson(obj);
                map.put(role.roleId(), role);
            }
        }
        return map;
    }

    private void writeRolesInternal(Map<String, RoleDefinition> roles) {
        ArrayNode arr = CoreJson.arrayNode();
        for (RoleDefinition r : roles.values()) {
            arr.add(r.toJson());
        }
        writeAtomic(rootDir().resolve("roles.json"), CoreJson.encodePrettily(arr));
    }

    private Map<String, NodeAcl> readAclsInternal() {
        Path file = rootDir().resolve("acls.json");
        Map<String, NodeAcl> map = new LinkedHashMap<>();
        if (!Files.isRegularFile(file)) {
            return map;
        }
        ArrayNode arr = readJsonArray(file);
        for (int i = 0; i < arr.size(); i++) {
            ObjectNode obj = CoreJson.getObjectAt(arr, i);
            if (obj != null) {
                NodeAcl acl = NodeAcl.fromJson(obj);
                map.put(acl.path().value(), acl);
            }
        }
        return map;
    }

    private void writeAclsInternal(Map<String, NodeAcl> acls) {
        ArrayNode arr = CoreJson.arrayNode();
        for (NodeAcl a : acls.values()) {
            arr.add(a.toJson());
        }
        writeAtomic(rootDir().resolve("acls.json"), CoreJson.encodePrettily(arr));
    }

    private Map<String, UserFavorite> readFavoritesInternal(String userId) {
        Path file = userFile("favorites", userId);
        Map<String, UserFavorite> map = new LinkedHashMap<>();
        if (!Files.isRegularFile(file)) {
            return map;
        }
        ArrayNode arr = readJsonArray(file);
        for (int i = 0; i < arr.size(); i++) {
            ObjectNode obj = CoreJson.getObjectAt(arr, i);
            if (obj != null) {
                UserFavorite fav = UserFavorite.fromJson(obj);
                map.put(fav.nodePath(), fav);
            }
        }
        return map;
    }

    private void writeFavoritesInternal(String userId, Map<String, UserFavorite> favs) {
        ArrayNode arr = CoreJson.arrayNode();
        for (UserFavorite f : favs.values()) {
            arr.add(f.toJson());
        }
        writeAtomic(userFile("favorites", userId), CoreJson.encodePrettily(arr));
    }

    private Map<String, UserSubscription> readSubscriptionsInternal(String userId) {
        Path file = userFile("subscriptions", userId);
        Map<String, UserSubscription> map = new LinkedHashMap<>();
        if (!Files.isRegularFile(file)) {
            return map;
        }
        ArrayNode arr = readJsonArray(file);
        for (int i = 0; i < arr.size(); i++) {
            ObjectNode obj = CoreJson.getObjectAt(arr, i);
            if (obj != null) {
                UserSubscription sub = UserSubscription.fromJson(obj);
                map.put(sub.nodePath(), sub);
            }
        }
        return map;
    }

    private void writeSubscriptionsInternal(String userId, Map<String, UserSubscription> subs) {
        ArrayNode arr = CoreJson.arrayNode();
        for (UserSubscription s : subs.values()) {
            arr.add(s.toJson());
        }
        writeAtomic(userFile("subscriptions", userId), CoreJson.encodePrettily(arr));
    }

    private Path userFile(String category, String userId) {
        return rootDir().resolve(category).resolve(hashKey(userId.trim().toLowerCase(Locale.ROOT)) + ".json");
    }

    private static ArrayNode readJsonArray(Path file) {
        try {
            String content = Files.readString(file, StandardCharsets.UTF_8).trim();
            return content.isEmpty() ? CoreJson.arrayNode() : CoreJson.parseArray(content);
        } catch (IOException e) {
            throw new IllegalStateException("Failed reading app state file " + file, e);
        }
    }

    private static void writeAtomic(Path target, String content) {
        try {
            Files.createDirectories(target.getParent());
            Path tmp = target.resolveSibling(target.getFileName() + ".tmp");
            Files.writeString(tmp, content, StandardCharsets.UTF_8);
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            try {
                Path tmp = target.resolveSibling(target.getFileName() + ".tmp");
                Files.writeString(tmp, content, StandardCharsets.UTF_8);
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException fallbackEx) {
                throw new IllegalStateException("Failed writing app state file " + target, fallbackEx);
            }
        }
    }

    private static String hashKey(String raw) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(raw.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, 24);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
