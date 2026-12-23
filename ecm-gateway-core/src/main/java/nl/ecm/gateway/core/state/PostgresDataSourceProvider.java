package nl.ecm.gateway.core.state;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Shared, lazily initialized {@link HikariDataSource} and versioned schema migration runner for
 * multi-pod OpenShift/MicroShift deployments backed by PostgreSQL.
 *
 * <p>Opens zero connections when running locally with {@code gateway.state.backend=filesystem}.
 * When PostgreSQL is enabled, pools connections efficiently across virtual threads and applies
 * idempotent migrations tracked in {@code ecm_schema_migrations}.
 */
@ApplicationScoped
public class PostgresDataSourceProvider {

    private static final Logger LOG = LoggerFactory.getLogger(PostgresDataSourceProvider.class);

    private record Migration(int version, String description, List<String> statements) {
    }

    private static final List<Migration> MIGRATIONS = List.of(
            new Migration(1, "Core AppStateStore tables (roles, ACLs, favorites, subscriptions)", List.of(
                    """
                    CREATE TABLE IF NOT EXISTS ecm_roles (
                        role_id VARCHAR(128) PRIMARY KEY,
                        payload_json TEXT NOT NULL,
                        sort_order INT NOT NULL DEFAULT 100,
                        updated_at TIMESTAMP NOT NULL
                    )
                    """,
                    """
                    CREATE TABLE IF NOT EXISTS ecm_node_acls (
                        node_path VARCHAR(1024) PRIMARY KEY,
                        inherit_from_parent BOOLEAN NOT NULL DEFAULT TRUE,
                        payload_json TEXT NOT NULL,
                        updated_at TIMESTAMP NOT NULL,
                        updated_by VARCHAR(255) NOT NULL
                    )
                    """,
                    """
                    CREATE TABLE IF NOT EXISTS ecm_user_favorites (
                        user_id VARCHAR(255) NOT NULL,
                        node_path VARCHAR(1024) NOT NULL,
                        node_id VARCHAR(255) NOT NULL,
                        label VARCHAR(512) NOT NULL,
                        is_collection BOOLEAN NOT NULL DEFAULT FALSE,
                        created_at TIMESTAMP NOT NULL,
                        PRIMARY KEY (user_id, node_path)
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_fav_user ON ecm_user_favorites (user_id)",
                    """
                    CREATE TABLE IF NOT EXISTS ecm_user_subscriptions (
                        user_id VARCHAR(255) NOT NULL,
                        node_path VARCHAR(1024) NOT NULL,
                        node_id VARCHAR(255) NOT NULL,
                        event_types_json TEXT NOT NULL,
                        created_at TIMESTAMP NOT NULL,
                        PRIMARY KEY (user_id, node_path)
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_sub_user ON ecm_user_subscriptions (user_id)"
            )),
            new Migration(2, "Multi-pod distributed WebDAV & WOPI locks", List.of(
                    """
                    CREATE TABLE IF NOT EXISTS ecm_webdav_locks (
                        lock_token VARCHAR(255) PRIMARY KEY,
                        node_path VARCHAR(1024) NOT NULL,
                        lock_scope VARCHAR(32) NOT NULL,
                        lock_type VARCHAR(32) NOT NULL,
                        lock_depth VARCHAR(32) NOT NULL,
                        lock_owner VARCHAR(512) NOT NULL,
                        timeout_seconds BIGINT NOT NULL,
                        expires_at TIMESTAMP NOT NULL,
                        created_by VARCHAR(255) NOT NULL,
                        modified BOOLEAN NOT NULL DEFAULT FALSE
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_locks_path ON ecm_webdav_locks (node_path)",
                    "CREATE INDEX IF NOT EXISTS idx_ecm_locks_expires ON ecm_webdav_locks (expires_at)"
            )),
            new Migration(3, "Multi-pod distributed OIDC browser sessions and CSRF states", List.of(
                    """
                    CREATE TABLE IF NOT EXISTS ecm_oidc_sessions (
                        session_id VARCHAR(128) PRIMARY KEY,
                        user_id VARCHAR(255) NOT NULL,
                        display_name VARCHAR(512) NOT NULL,
                        auth_type VARCHAR(64) NOT NULL,
                        roles_json TEXT NOT NULL,
                        groups_json TEXT NOT NULL,
                        access_token TEXT NOT NULL,
                        id_token TEXT,
                        expires_at TIMESTAMP NOT NULL,
                        raw_claims_json TEXT NOT NULL
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_oidc_sess_exp ON ecm_oidc_sessions (expires_at)",
                    """
                    CREATE TABLE IF NOT EXISTS ecm_oidc_states (
                        state_token VARCHAR(128) PRIMARY KEY,
                        expires_at TIMESTAMP NOT NULL
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_oidc_state_exp ON ecm_oidc_states (expires_at)"
            )),
            new Migration(4, "Backend-agnostic folder policies and smart-folder metadata overlay", List.of(
                    """
                    CREATE TABLE IF NOT EXISTS ecm_node_metadata (
                        node_path VARCHAR(1024) PRIMARY KEY,
                        payload_json TEXT NOT NULL,
                        updated_at TIMESTAMP NOT NULL
                    )
                    """
            )),
            new Migration(5, "Delegated department administration scopes for large subtrees", List.of(
                    """
                    CREATE TABLE IF NOT EXISTS ecm_department_scopes (
                        scope_id VARCHAR(128) PRIMARY KEY,
                        root_path VARCHAR(1024) NOT NULL,
                        payload_json TEXT NOT NULL,
                        updated_at TIMESTAMP NOT NULL
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_scopes_root ON ecm_department_scopes (root_path)"
            )),
            new Migration(6, "Before/After compliance ACL audit trail", List.of(
                    """
                    CREATE TABLE IF NOT EXISTS ecm_acl_audit_log (
                        audit_id VARCHAR(64) PRIMARY KEY,
                        created_at TIMESTAMP NOT NULL,
                        actor VARCHAR(256) NOT NULL,
                        action VARCHAR(64) NOT NULL,
                        node_path VARCHAR(1024) NOT NULL,
                        scope_id VARCHAR(128),
                        reason TEXT,
                        payload_json TEXT NOT NULL
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_acl_audit_created ON ecm_acl_audit_log (created_at DESC)",
                    "CREATE INDEX IF NOT EXISTS idx_ecm_acl_audit_path ON ecm_acl_audit_log (node_path)",
                    "CREATE INDEX IF NOT EXISTS idx_ecm_acl_audit_actor ON ecm_acl_audit_log (actor)"
            )),
            new Migration(7, "Multi-pod shared ephemeral staging for Office lock and Safe-Save temp files", List.of(
                    """
                    CREATE TABLE IF NOT EXISTS ecm_temp_staging (
                        node_path VARCHAR(1024) PRIMARY KEY,
                        owner_user VARCHAR(256) NOT NULL,
                        content_type VARCHAR(256) NOT NULL,
                        content_bytes BYTEA NOT NULL,
                        backup_of_path VARCHAR(1024),
                        etag VARCHAR(128) NOT NULL,
                        created_at TIMESTAMP NOT NULL,
                        updated_at TIMESTAMP NOT NULL,
                        expires_at TIMESTAMP NOT NULL
                    )
                    """,
                    "CREATE INDEX IF NOT EXISTS idx_ecm_temp_staging_expires ON ecm_temp_staging (expires_at)"
            ))
    );

    @Inject
    GatewayConfig config;

    private volatile HikariDataSource dataSource;
    private volatile boolean migrationsApplied;
    private volatile String jdbcUrlOverride;
    private volatile String usernameOverride;
    private volatile String passwordOverride;

    public synchronized void setConnectionOverride(String jdbcUrl, String username, String password) {
        closeQuietly();
        this.jdbcUrlOverride = jdbcUrl;
        this.usernameOverride = username;
        this.passwordOverride = password;
        this.migrationsApplied = false;
    }

    public boolean isPostgresStateActive() {
        if (jdbcUrlOverride != null && !jdbcUrlOverride.isBlank()) {
            return true;
        }
        if (config == null || config.state() == null || config.state().backend() == null) {
            return false;
        }
        String b = config.state().backend().trim().toLowerCase();
        return "postgresql".equals(b) || "postgres".equals(b) || "pg".equals(b) || "jdbc".equals(b);
    }

    public Connection getConnection() throws SQLException {
        HikariDataSource ds = ensureDataSource();
        ensureMigrations(ds);
        return ds.getConnection();
    }

    /**
     * Lightweight readiness probe for {@code /q/health/ready}. Returns {@code true} when a pooled
     * connection succeeds with {@code SELECT 1}.
     */
    public boolean ping() {
        try (Connection conn = getConnection();
             Statement st = conn.createStatement();
             ResultSet rs = st.executeQuery("SELECT 1")) {
            return rs.next();
        } catch (Exception e) {
            LOG.warn("PostgreSQL readiness ping failed: {}", e.getMessage());
            return false;
        }
    }

    private HikariDataSource ensureDataSource() {
        HikariDataSource existing = dataSource;
        if (existing != null && !existing.isClosed()) {
            return existing;
        }
        synchronized (this) {
            if (dataSource != null && !dataSource.isClosed()) {
                return dataSource;
            }
            GatewayConfig.PostgresStateConfig pg = config != null && config.state() != null
                    ? config.state().postgres()
                    : null;
            String url = jdbcUrlOverride != null
                    ? jdbcUrlOverride
                    : (pg != null ? pg.jdbcUrl().orElse(null) : null);
            if (url == null || url.isBlank()) {
                throw new IllegalStateException("Missing gateway.state.postgres.jdbc-url for postgresql backend");
            }
            String user = usernameOverride != null ? usernameOverride : (pg != null ? pg.username().orElse("") : "");
            String pass = passwordOverride != null ? passwordOverride : (pg != null ? pg.password().orElse("") : "");

            HikariConfig hc = new HikariConfig();
            hc.setPoolName("ecm-gateway-pg-pool");
            hc.setJdbcUrl(url.trim());
            if (!user.isEmpty()) {
                hc.setUsername(user);
            }
            if (!pass.isEmpty()) {
                hc.setPassword(pass);
            }
            hc.setMaximumPoolSize(pg != null ? Math.max(2, pg.maxPoolSize()) : 20);
            hc.setMinimumIdle(pg != null ? Math.max(0, pg.minIdle()) : 2);
            hc.setConnectionTimeout(pg != null ? Math.max(1000L, pg.connectionTimeoutMs()) : 10_000L);
            hc.setIdleTimeout(pg != null ? Math.max(30_000L, pg.idleTimeoutMs()) : 300_000L);
            hc.setMaxLifetime(pg != null ? Math.max(60_000L, pg.maxLifetimeMs()) : 1_800_000L);
            hc.setConnectionTestQuery("SELECT 1");
            hc.addDataSourceProperty("ApplicationName", "ecm-gateway");

            dataSource = new HikariDataSource(hc);
            LOG.info("Initialized HikariCP PostgreSQL pool (pool={}, maxPoolSize={}, minIdle={})",
                    hc.getPoolName(), hc.getMaximumPoolSize(), hc.getMinimumIdle());
            return dataSource;
        }
    }

    private void ensureMigrations(HikariDataSource ds) {
        if (migrationsApplied) {
            return;
        }
        synchronized (this) {
            if (migrationsApplied) {
                return;
            }
            boolean autoCreate = config == null
                    || config.state() == null
                    || config.state().postgres() == null
                    || config.state().postgres().autoCreateSchema();
            if (!autoCreate) {
                migrationsApplied = true;
                return;
            }
            try (Connection conn = ds.getConnection()) {
                try (Statement st = conn.createStatement()) {
                    st.execute("""
                            CREATE TABLE IF NOT EXISTS ecm_schema_migrations (
                                version INT PRIMARY KEY,
                                description VARCHAR(255) NOT NULL,
                                applied_at TIMESTAMP NOT NULL
                            )
                            """);
                }
                for (Migration m : MIGRATIONS) {
                    if (isVersionApplied(conn, m.version())) {
                        continue;
                    }
                    boolean prevAutoCommit = conn.getAutoCommit();
                    conn.setAutoCommit(false);
                    try {
                        try (Statement st = conn.createStatement()) {
                            for (String sql : m.statements()) {
                                st.execute(sql.trim());
                            }
                        }
                        try (PreparedStatement ps = conn.prepareStatement(
                                "INSERT INTO ecm_schema_migrations (version, description, applied_at) VALUES (?, ?, ?) "
                                        + "ON CONFLICT (version) DO NOTHING")) {
                            ps.setInt(1, m.version());
                            ps.setString(2, m.description());
                            ps.setTimestamp(3, Timestamp.from(Instant.now()));
                            ps.executeUpdate();
                        }
                        conn.commit();
                        LOG.info("Applied PostgreSQL schema migration V{}: {}", m.version(), m.description());
                    } catch (SQLException e) {
                        try {
                            conn.rollback();
                        } catch (SQLException ignored) {
                        }
                        throw e;
                    } finally {
                        conn.setAutoCommit(prevAutoCommit);
                    }
                }
            } catch (SQLException e) {
                throw new IllegalStateException("Failed applying PostgreSQL schema migrations: " + e.getMessage(), e);
            }
            migrationsApplied = true;
        }
    }

    private static boolean isVersionApplied(Connection conn, int version) throws SQLException {
        try (PreparedStatement ps = conn.prepareStatement("SELECT 1 FROM ecm_schema_migrations WHERE version = ?")) {
            ps.setInt(1, version);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    @PreDestroy
    public synchronized void closeQuietly() {
        HikariDataSource ds = dataSource;
        dataSource = null;
        if (ds != null && !ds.isClosed()) {
            ds.close();
            LOG.info("Closed HikariCP PostgreSQL pool");
        }
    }
}
