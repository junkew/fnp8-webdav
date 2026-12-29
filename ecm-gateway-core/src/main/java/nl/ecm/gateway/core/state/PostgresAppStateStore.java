package nl.ecm.gateway.core.state;

import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.json.CoreJson;
import nl.ecm.gateway.core.rbac.DefaultRoleCatalog;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;

/**
 * Scalable JDBC PostgreSQL implementation of {@link AppStateStore} targeting MicroShift/OpenShift
 * PostgreSQL instances (designed for 10,000+ users without polluting IBM FileNet P8 ObjectStore).
 *
 * <p>Uses exclusively parameterized {@link PreparedStatement} queries and automatically initializes
 * indexed tables ({@code ecm_roles}, {@code ecm_node_acls}, {@code ecm_user_favorites},
 * {@code ecm_user_subscriptions}) when {@code gateway.state.postgres.auto-create-schema=true}.
 */
public class PostgresAppStateStore implements AppStateStore {

    public static final String DDL_SCHEMA = """
            CREATE TABLE IF NOT EXISTS ecm_roles (
                role_id VARCHAR(128) PRIMARY KEY,
                payload_json TEXT NOT NULL,
                sort_order INT NOT NULL DEFAULT 100,
                updated_at TIMESTAMP NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ecm_node_acls (
                node_path VARCHAR(1024) PRIMARY KEY,
                inherit_from_parent BOOLEAN NOT NULL DEFAULT TRUE,
                payload_json TEXT NOT NULL,
                updated_at TIMESTAMP NOT NULL,
                updated_by VARCHAR(255) NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ecm_user_favorites (
                user_id VARCHAR(255) NOT NULL,
                node_path VARCHAR(1024) NOT NULL,
                node_id VARCHAR(255) NOT NULL,
                label VARCHAR(512) NOT NULL,
                is_collection BOOLEAN NOT NULL DEFAULT FALSE,
                created_at TIMESTAMP NOT NULL,
                PRIMARY KEY (user_id, node_path)
            );
            CREATE INDEX IF NOT EXISTS idx_ecm_fav_user ON ecm_user_favorites (user_id);
            CREATE TABLE IF NOT EXISTS ecm_user_subscriptions (
                user_id VARCHAR(255) NOT NULL,
                node_path VARCHAR(1024) NOT NULL,
                node_id VARCHAR(255) NOT NULL,
                event_types_json TEXT NOT NULL,
                created_at TIMESTAMP NOT NULL,
                PRIMARY KEY (user_id, node_path)
            );
            CREATE INDEX IF NOT EXISTS idx_ecm_sub_user ON ecm_user_subscriptions (user_id);
            """;

    private final PostgresDataSourceProvider dataSourceProvider;

    public PostgresAppStateStore(PostgresDataSourceProvider dataSourceProvider) {
        this.dataSourceProvider = dataSourceProvider;
    }

    public void setConnectionOverride(String jdbcUrl, String username, String password) {
        dataSourceProvider.setConnectionOverride(jdbcUrl, username, password);
    }

    @Override
    public String backendName() {
        return "postgresql";
    }

    @Override
    public Set<String> aliases() {
        return Set.of("postgres", "pg", "jdbc");
    }

    @Override
    public List<RoleDefinition> listRoles() {
        ensureSchema();
        List<RoleDefinition> result = new ArrayList<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT payload_json FROM ecm_roles ORDER BY sort_order ASC, role_id ASC");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                result.add(RoleDefinition.fromJson(CoreJson.parseObject(rs.getString(1))));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed listing roles from PostgreSQL", e);
        }
        if (result.isEmpty()) {
            seedDefaultRolesIfEmpty();
            return DefaultRoleCatalog.defaults();
        }
        return List.copyOf(result);
    }

    private void seedDefaultRolesIfEmpty() {
        String sql = """
                INSERT INTO ecm_roles (role_id, payload_json, sort_order, updated_at)
                VALUES (?, ?, ?, NOW())
                ON CONFLICT (role_id) DO NOTHING
                """;
        try (Connection conn = openConnection()) {
            boolean prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement lock = conn.prepareStatement("SELECT pg_advisory_xact_lock(8811223344)")) {
                    lock.execute();
                }
                int idx = 1;
                try (PreparedStatement ps = conn.prepareStatement(sql)) {
                    for (RoleDefinition def : DefaultRoleCatalog.defaults()) {
                        ps.setString(1, def.roleId());
                        ps.setString(2, CoreJson.encode(def.toJson()));
                        ps.setInt(3, idx++);
                        ps.addBatch();
                    }
                    ps.executeBatch();
                }
                conn.commit();
            } catch (SQLException e) {
                try {
                    conn.rollback();
                } catch (SQLException ignored) {
                }
                throw e;
            } finally {
                conn.setAutoCommit(prevAuto);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed seeding default roles in PostgreSQL", e);
        }
    }

    @Override
    public Optional<RoleDefinition> findRole(String roleId) {
        if (roleId == null || roleId.isBlank()) {
            return Optional.empty();
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT payload_json FROM ecm_roles WHERE role_id = ?")) {
            ps.setString(1, roleId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(RoleDefinition.fromJson(CoreJson.parseObject(rs.getString(1))));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed reading role " + roleId + " from PostgreSQL", e);
        }
        return Optional.empty();
    }

    @Override
    public RoleDefinition saveRole(RoleDefinition role) {
        ensureSchema();
        try (Connection conn = openConnection()) {
            upsertRole(conn, role, 100);
            return role;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed saving role " + role.roleId() + " to PostgreSQL", e);
        }
    }

    @Override
    public boolean deleteRole(String roleId) {
        if (roleId == null || roleId.isBlank()) {
            return false;
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_roles WHERE role_id = ?")) {
            ps.setString(1, roleId.trim());
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed deleting role " + roleId + " from PostgreSQL", e);
        }
    }

    @Override
    public void resetDefaultRoles() {
        ensureSchema();
        try (Connection conn = openConnection()) {
            boolean prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                try (PreparedStatement lock = conn.prepareStatement("SELECT pg_advisory_xact_lock(8811223344)")) {
                    lock.execute();
                }
                try (Statement st = conn.createStatement()) {
                    st.executeUpdate("DELETE FROM ecm_roles");
                }
                int idx = 1;
                for (RoleDefinition def : DefaultRoleCatalog.defaults()) {
                    upsertRole(conn, def, idx++);
                }
                conn.commit();
            } catch (SQLException e) {
                try {
                    conn.rollback();
                } catch (SQLException ignored) {
                }
                throw e;
            } finally {
                conn.setAutoCommit(prevAuto);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed resetting default roles in PostgreSQL", e);
        }
    }

    @Override
    public Optional<NodeAcl> findNodeAcl(DavPath path) {
        if (path == null) {
            return Optional.empty();
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT payload_json FROM ecm_node_acls WHERE node_path = ?")) {
            ps.setString(1, path.value());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(NodeAcl.fromJson(CoreJson.parseObject(rs.getString(1))));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed reading ACL for " + path + " from PostgreSQL", e);
        }
        return Optional.empty();
    }

    @Override
    public Map<DavPath, NodeAcl> findNodeAcls(List<DavPath> paths) {
        if (paths == null || paths.isEmpty()) {
            return Map.of();
        }
        ensureSchema();
        String[] pathValues = paths.stream()
                .filter(java.util.Objects::nonNull)
                .map(DavPath::value)
                .distinct()
                .toArray(String[]::new);
        if (pathValues.length == 0) {
            return Map.of();
        }
        Map<DavPath, NodeAcl> out = new LinkedHashMap<>();
        try (Connection conn = openConnection()) {
            Array arr = conn.createArrayOf("text", pathValues);
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT node_path, payload_json FROM ecm_node_acls WHERE node_path = ANY(?)")) {
                ps.setArray(1, arr);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        DavPath p = DavPath.of(rs.getString(1));
                        out.put(p, NodeAcl.fromJson(CoreJson.parseObject(rs.getString(2))));
                    }
                }
            } finally {
                arr.free();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed batch-reading ACLs from PostgreSQL", e);
        }
        return Map.copyOf(out);
    }

    @Override
    public List<NodeAcl> listNodeAcls() {
        ensureSchema();
        List<NodeAcl> result = new ArrayList<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT payload_json FROM ecm_node_acls ORDER BY node_path ASC");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                result.add(NodeAcl.fromJson(CoreJson.parseObject(rs.getString(1))));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed listing node ACLs from PostgreSQL", e);
        }
        return List.copyOf(result);
    }

    @Override
    public NodeAcl saveNodeAcl(NodeAcl acl) {
        ensureSchema();
        String sql = """
                INSERT INTO ecm_node_acls (node_path, inherit_from_parent, payload_json, updated_at, updated_by)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (node_path) DO UPDATE
                SET inherit_from_parent = EXCLUDED.inherit_from_parent,
                    payload_json = EXCLUDED.payload_json,
                    updated_at = EXCLUDED.updated_at,
                    updated_by = EXCLUDED.updated_by
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, acl.path().value());
            ps.setBoolean(2, acl.inheritFromParent());
            ps.setString(3, CoreJson.encode(acl.toJson()));
            ps.setTimestamp(4, Timestamp.from(acl.updatedAt()));
            ps.setString(5, acl.updatedBy());
            ps.executeUpdate();
            return acl;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed saving ACL for " + acl.path() + " to PostgreSQL", e);
        }
    }

    @Override
    public void deleteNodeAcl(DavPath path) {
        if (path == null) {
            return;
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_node_acls WHERE node_path = ?")) {
            ps.setString(1, path.value());
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed deleting ACL for " + path + " from PostgreSQL", e);
        }
    }

    @Override
    public List<UserFavorite> listFavorites(String userId) {
        if (userId == null || userId.isBlank()) {
            return List.of();
        }
        ensureSchema();
        List<UserFavorite> list = new ArrayList<>();
        String sql = "SELECT user_id, node_id, node_path, label, is_collection, created_at "
                + "FROM ecm_user_favorites WHERE user_id = ? ORDER BY created_at DESC";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, userId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    list.add(new UserFavorite(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getBoolean(5),
                            rs.getTimestamp(6).toInstant()
                    ));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed listing favorites from PostgreSQL", e);
        }
        return List.copyOf(list);
    }

    @Override
    public UserFavorite saveFavorite(UserFavorite favorite) {
        ensureSchema();
        String sql = """
                INSERT INTO ecm_user_favorites (user_id, node_path, node_id, label, is_collection, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT (user_id, node_path) DO UPDATE
                SET node_id = EXCLUDED.node_id,
                    label = EXCLUDED.label,
                    is_collection = EXCLUDED.is_collection
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, favorite.userId());
            ps.setString(2, favorite.nodePath());
            ps.setString(3, favorite.nodeId());
            ps.setString(4, favorite.label());
            ps.setBoolean(5, favorite.collection());
            ps.setTimestamp(6, Timestamp.from(favorite.createdAt()));
            ps.executeUpdate();
            return favorite;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed saving favorite to PostgreSQL", e);
        }
    }

    @Override
    public boolean removeFavorite(String userId, String nodePath) {
        if (userId == null || userId.isBlank() || nodePath == null || nodePath.isBlank()) {
            return false;
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "DELETE FROM ecm_user_favorites WHERE user_id = ? AND node_path = ?")) {
            ps.setString(1, userId.trim());
            ps.setString(2, DavPath.of(nodePath).value());
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed deleting favorite from PostgreSQL", e);
        }
    }

    @Override
    public List<UserSubscription> listSubscriptions(String userId) {
        if (userId == null || userId.isBlank()) {
            return List.of();
        }
        ensureSchema();
        List<UserSubscription> list = new ArrayList<>();
        String sql = "SELECT user_id, node_id, node_path, event_types_json, created_at "
                + "FROM ecm_user_subscriptions WHERE user_id = ? ORDER BY created_at DESC";
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, userId.trim());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    ArrayNode arr = CoreJson.parseArray(rs.getString(4));
                    List<String> events = new ArrayList<>();
                    for (int i = 0; i < arr.size(); i++) {
                        events.add(CoreJson.getStringAt(arr, i));
                    }
                    list.add(new UserSubscription(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            events,
                            rs.getTimestamp(5).toInstant()
                    ));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed listing subscriptions from PostgreSQL", e);
        }
        return List.copyOf(list);
    }

    @Override
    public UserSubscription saveSubscription(UserSubscription subscription) {
        ensureSchema();
        String sql = """
                INSERT INTO ecm_user_subscriptions (user_id, node_path, node_id, event_types_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT (user_id, node_path) DO UPDATE
                SET node_id = EXCLUDED.node_id,
                    event_types_json = EXCLUDED.event_types_json
                """;
        ArrayNode arr = CoreJson.stringArray(subscription.eventTypes());
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, subscription.userId());
            ps.setString(2, subscription.nodePath());
            ps.setString(3, subscription.nodeId());
            ps.setString(4, CoreJson.encode(arr));
            ps.setTimestamp(5, Timestamp.from(subscription.createdAt()));
            ps.executeUpdate();
            return subscription;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed saving subscription to PostgreSQL", e);
        }
    }

    @Override
    public boolean removeSubscription(String userId, String nodePath) {
        if (userId == null || userId.isBlank() || nodePath == null || nodePath.isBlank()) {
            return false;
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "DELETE FROM ecm_user_subscriptions WHERE user_id = ? AND node_path = ?")) {
            ps.setString(1, userId.trim());
            ps.setString(2, DavPath.of(nodePath).value());
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed deleting subscription from PostgreSQL", e);
        }
    }

    @Override
    public Map<String, String> findNodeMetadata(DavPath path) {
        if (path == null) {
            return Map.of();
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("SELECT payload_json FROM ecm_node_metadata WHERE node_path = ?")) {
            ps.setString(1, path.value());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    ObjectNode obj = CoreJson.parseObject(rs.getString(1));
                    Map<String, String> out = new LinkedHashMap<>();
                    Iterator<String> keys = obj.fieldNames();
                    while (keys.hasNext()) {
                        String k = keys.next();
                        String v = CoreJson.getString(obj, k);
                        if (v != null) {
                            out.put(k, v);
                        }
                    }
                    return Map.copyOf(out);
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed reading node metadata from PostgreSQL", e);
        }
        return Map.of();
    }

    @Override
    public Map<DavPath, Map<String, String>> findNodeMetadataBatch(List<DavPath> paths) {
        if (paths == null || paths.isEmpty()) {
            return Map.of();
        }
        ensureSchema();
        String[] pathValues = paths.stream()
                .filter(java.util.Objects::nonNull)
                .map(DavPath::value)
                .distinct()
                .toArray(String[]::new);
        if (pathValues.length == 0) {
            return Map.of();
        }
        Map<DavPath, Map<String, String>> out = new LinkedHashMap<>();
        try (Connection conn = openConnection()) {
            Array arr = conn.createArrayOf("text", pathValues);
            try (PreparedStatement ps = conn.prepareStatement(
                    "SELECT node_path, payload_json FROM ecm_node_metadata WHERE node_path = ANY(?)")) {
                ps.setArray(1, arr);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        DavPath p = DavPath.of(rs.getString(1));
                        ObjectNode obj = CoreJson.parseObject(rs.getString(2));
                        Map<String, String> props = new LinkedHashMap<>();
                        Iterator<String> keys = obj.fieldNames();
                        while (keys.hasNext()) {
                            String k = keys.next();
                            String v = CoreJson.getString(obj, k);
                            if (v != null) {
                                props.put(k, v);
                            }
                        }
                        if (!props.isEmpty()) {
                            out.put(p, Map.copyOf(props));
                        }
                    }
                }
            } finally {
                arr.free();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed batch-reading node metadata from PostgreSQL", e);
        }
        return Map.copyOf(out);
    }

    @Override
    public void moveNodeMetadata(DavPath source, DavPath destination) {
        if (source == null || destination == null || source.equals(destination) || source.isRoot()) {
            return;
        }
        ensureSchema();
        String src = source.value();
        String dst = destination.value();
        String srcPrefix = src + "/";
        try (Connection conn = openConnection()) {
            boolean prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                // Remove any stale metadata at target path first so primary-key updates cannot collide
                try (PreparedStatement del = conn.prepareStatement(
                        "DELETE FROM ecm_node_metadata WHERE node_path = ? OR node_path LIKE ? ESCAPE '\\'")) {
                    del.setString(1, dst);
                    del.setString(2, escapeLikeLiteral(dst) + "/%");
                    del.executeUpdate();
                }
                // Move exact node
                try (PreparedStatement updExact = conn.prepareStatement(
                        "UPDATE ecm_node_metadata SET node_path = ?, updated_at = NOW() WHERE node_path = ?")) {
                    updExact.setString(1, dst);
                    updExact.setString(2, src);
                    updExact.executeUpdate();
                }
                // Move descendants in subtree
                try (PreparedStatement updSub = conn.prepareStatement(
                        "UPDATE ecm_node_metadata SET node_path = ? || SUBSTRING(node_path FROM ?), updated_at = NOW() "
                                + "WHERE node_path LIKE ? ESCAPE '\\'")) {
                    updSub.setString(1, dst);
                    updSub.setInt(2, src.length() + 1);
                    updSub.setString(3, escapeLikeLiteral(srcPrefix) + "%");
                    updSub.executeUpdate();
                }
                conn.commit();
            } catch (SQLException e) {
                try {
                    conn.rollback();
                } catch (SQLException ignored) {
                }
                throw e;
            } finally {
                conn.setAutoCommit(prevAuto);
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed moving node metadata in PostgreSQL from " + source + " to " + destination, e);
        }
    }

    @Override
    public void saveNodeMetadata(DavPath path, Map<String, String> properties) {
        if (path == null) {
            return;
        }
        if (properties == null || properties.isEmpty()) {
            deleteNodeMetadata(path);
            return;
        }
        ensureSchema();
        ObjectNode obj = CoreJson.objectNode();
        properties.forEach(obj::put);
        String sql = """
                INSERT INTO ecm_node_metadata (node_path, payload_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT (node_path) DO UPDATE
                SET payload_json = EXCLUDED.payload_json,
                    updated_at = EXCLUDED.updated_at
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, path.value());
            ps.setString(2, CoreJson.encode(obj));
            ps.setTimestamp(3, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed saving node metadata to PostgreSQL", e);
        }
    }

    @Override
    public void deleteNodeMetadata(DavPath path) {
        if (path == null) {
            return;
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "DELETE FROM ecm_node_metadata WHERE node_path = ? OR node_path LIKE ? ESCAPE '\\'")) {
            ps.setString(1, path.value());
            ps.setString(2, "/".equals(path.value()) ? "/%" : escapeLikeLiteral(path.value()) + "/%");
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed deleting node metadata from PostgreSQL", e);
        }
    }

    @Override
    public List<DepartmentScope> listDepartmentScopes() {
        ensureSchema();
        List<DepartmentScope> result = new ArrayList<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT payload_json FROM ecm_department_scopes ORDER BY scope_id ASC");
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                result.add(DepartmentScope.fromJson(CoreJson.parseObject(rs.getString(1))));
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed listing department scopes from PostgreSQL", e);
        }
        return List.copyOf(result);
    }

    @Override
    public DepartmentScope saveDepartmentScope(DepartmentScope scope) {
        ensureSchema();
        String sql = """
                INSERT INTO ecm_department_scopes (scope_id, root_path, payload_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (scope_id) DO UPDATE
                SET root_path = EXCLUDED.root_path,
                    payload_json = EXCLUDED.payload_json,
                    updated_at = EXCLUDED.updated_at
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, scope.scopeId());
            ps.setString(2, scope.rootPath());
            ps.setString(3, CoreJson.encode(scope.toJson()));
            ps.setTimestamp(4, Timestamp.from(scope.updatedAt()));
            ps.executeUpdate();
            return scope;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed saving department scope " + scope.scopeId() + " to PostgreSQL", e);
        }
    }

    @Override
    public boolean deleteDepartmentScope(String scopeId) {
        if (scopeId == null || scopeId.isBlank()) {
            return false;
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_department_scopes WHERE scope_id = ?")) {
            ps.setString(1, scopeId.trim().toLowerCase(java.util.Locale.ROOT));
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed deleting department scope " + scopeId + " from PostgreSQL", e);
        }
    }

    @Override
    public void appendAclAudit(AclAuditEntry entry) {
        if (entry == null) {
            return;
        }
        ensureSchema();
        String sql = """
                INSERT INTO ecm_acl_audit_log
                    (audit_id, created_at, actor, action, node_path, scope_id, reason, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, entry.auditId());
            ps.setTimestamp(2, Timestamp.from(entry.timestamp()));
            ps.setString(3, entry.actor());
            ps.setString(4, entry.action());
            ps.setString(5, entry.path());
            ps.setString(6, entry.scopeId());
            ps.setString(7, entry.reason());
            ps.setString(8, CoreJson.encode(entry.toJson()));
            ps.executeUpdate();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed appending ACL audit entry to PostgreSQL", e);
        }
    }

    @Override
    public List<AclAuditEntry> listAclAudit(String pathPrefix, String actor, int limit) {
        ensureSchema();
        int max = Math.max(1, Math.min(limit <= 0 ? 100 : limit, 500));
        String normPath = pathPrefix == null ? "" : pathPrefix.trim();
        String normActor = actor == null ? "" : actor.trim().toLowerCase(java.util.Locale.ROOT);
        StringBuilder sql = new StringBuilder("SELECT payload_json FROM ecm_acl_audit_log WHERE 1=1");
        List<Object> params = new ArrayList<>();
        if (!normPath.isEmpty() && !"/".equals(normPath)) {
            sql.append(" AND (node_path = ? OR node_path LIKE ? ESCAPE '\\')");
            params.add(normPath);
            params.add(escapeLikeLiteral(normPath) + "/%");
        }
        if (!normActor.isEmpty()) {
            sql.append(" AND LOWER(actor) LIKE ? ESCAPE '\\'");
            params.add("%" + escapeLikeLiteral(normActor) + "%");
        }
        sql.append(" ORDER BY created_at DESC LIMIT ?");
        params.add(max);

        List<AclAuditEntry> result = new ArrayList<>();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql.toString())) {
            for (int i = 0; i < params.size(); i++) {
                Object p = params.get(i);
                if (p instanceof Integer iv) {
                    ps.setInt(i + 1, iv);
                } else {
                    ps.setString(i + 1, String.valueOf(p));
                }
            }
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(AclAuditEntry.fromJson(CoreJson.parseObject(rs.getString(1))));
                }
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed listing ACL audit log from PostgreSQL", e);
        }
        return List.copyOf(result);
    }

    @Override
    public void saveStagedTempFile(StagedTempFile file) {
        if (file == null) {
            return;
        }
        ensureSchema();
        String sql = """
                INSERT INTO ecm_temp_staging
                    (node_path, owner_user, content_type, content_bytes, backup_of_path, etag, created_at, updated_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (node_path) DO UPDATE
                SET owner_user = EXCLUDED.owner_user,
                    content_type = EXCLUDED.content_type,
                    content_bytes = EXCLUDED.content_bytes,
                    backup_of_path = EXCLUDED.backup_of_path,
                    etag = EXCLUDED.etag,
                    updated_at = EXCLUDED.updated_at,
                    expires_at = EXCLUDED.expires_at
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, file.path());
            ps.setString(2, file.ownerUser());
            ps.setString(3, file.contentType());
            ps.setBytes(4, file.content());
            ps.setString(5, file.backupOfPath());
            ps.setString(6, file.etag());
            ps.setTimestamp(7, Timestamp.from(file.createdAt()));
            ps.setTimestamp(8, Timestamp.from(file.updatedAt()));
            ps.setTimestamp(9, Timestamp.from(file.expiresAt()));
            ps.executeUpdate();
            // Opportunistic cleanup of expired temp staging entries
            try (PreparedStatement purge = conn.prepareStatement("DELETE FROM ecm_temp_staging WHERE expires_at < ?")) {
                purge.setTimestamp(1, Timestamp.from(Instant.now()));
                purge.executeUpdate();
            }
        } catch (SQLException e) {
            throw new IllegalStateException("Failed saving staged temp file " + file.path() + " to PostgreSQL", e);
        }
    }

    @Override
    public Optional<StagedTempFile> findStagedTempFile(DavPath path) {
        if (path == null) {
            return Optional.empty();
        }
        ensureSchema();
        String sql = """
                SELECT node_path, owner_user, content_type, content_bytes, backup_of_path, etag,
                       created_at, updated_at, expires_at
                FROM ecm_temp_staging
                WHERE node_path = ? AND expires_at >= ?
                """;
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, path.value());
            ps.setTimestamp(2, Timestamp.from(Instant.now()));
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return Optional.of(new StagedTempFile(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getBytes(4),
                            rs.getString(5),
                            rs.getString(6),
                            rs.getTimestamp(7).toInstant(),
                            rs.getTimestamp(8).toInstant(),
                            rs.getTimestamp(9).toInstant()
                    ));
                }
            }
            return Optional.empty();
        } catch (SQLException e) {
            throw new IllegalStateException("Failed reading staged temp file " + path + " from PostgreSQL", e);
        }
    }

    @Override
    public boolean deleteStagedTempFile(DavPath path) {
        if (path == null) {
            return false;
        }
        ensureSchema();
        try (Connection conn = openConnection();
             PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_temp_staging WHERE node_path = ?")) {
            ps.setString(1, path.value());
            return ps.executeUpdate() > 0;
        } catch (SQLException e) {
            throw new IllegalStateException("Failed deleting staged temp file " + path + " from PostgreSQL", e);
        }
    }

    private void upsertRole(Connection conn, RoleDefinition role, int sortOrder) throws SQLException {
        String sql = """
                INSERT INTO ecm_roles (role_id, payload_json, sort_order, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT (role_id) DO UPDATE
                SET payload_json = EXCLUDED.payload_json,
                    updated_at = EXCLUDED.updated_at
                """;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, role.roleId());
            ps.setString(2, CoreJson.encode(role.toJson()));
            ps.setInt(3, sortOrder);
            ps.setTimestamp(4, Timestamp.from(Instant.now()));
            ps.executeUpdate();
        }
    }

    private void ensureSchema() {
        // Handled idempotently via versioned migrations in PostgresDataSourceProvider.getConnection()
    }

    private Connection openConnection() throws SQLException {
        return dataSourceProvider.getConnection();
    }

    private static String escapeLikeLiteral(String raw) {
        return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
