package nl.ecm.gateway.core.state;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Locale;
import java.util.concurrent.locks.ReentrantLock;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;
import nl.ecm.gateway.core.config.GatewayConfig;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.output.MigrateResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Shared, lazily initialized {@link HikariDataSource} and Flyway schema migration manager for
 * multi-pod OpenShift/MicroShift deployments backed by PostgreSQL.
 *
 * <p>Uses {@link ReentrantLock} (zero Java 21 virtual-thread carrier pinning), PostgreSQL HA
 * socket/statement timeouts, and Flyway's advisory-locked migrations under {@code db/migration}.
 */
public class PostgresDataSourceProvider {

    private static final Logger LOG = LoggerFactory.getLogger(PostgresDataSourceProvider.class);

    private final GatewayConfig config;

    public PostgresDataSourceProvider() {
        this(null);
    }

    public PostgresDataSourceProvider(GatewayConfig config) {
        this.config = config;
    }

    private final ReentrantLock initLock = new ReentrantLock();
    private volatile HikariDataSource dataSource;
    private volatile boolean migrationsApplied;
    private volatile String jdbcUrlOverride;
    private volatile String usernameOverride;
    private volatile String passwordOverride;

    public void setConnectionOverride(String jdbcUrl, String username, String password) {
        initLock.lock();
        try {
            closeQuietly();
            this.jdbcUrlOverride = jdbcUrl;
            this.usernameOverride = username;
            this.passwordOverride = password;
            this.migrationsApplied = false;
        } finally {
            initLock.unlock();
        }
    }

    public boolean isPostgresStateActive() {
        if (jdbcUrlOverride != null && !jdbcUrlOverride.isBlank()) {
            return true;
        }
        if (config == null || config.state() == null || config.state().backend() == null) {
            return false;
        }
        String b = config.state().backend().trim().toLowerCase(Locale.ROOT);
        return "postgresql".equals(b) || "postgres".equals(b) || "pg".equals(b) || "jdbc".equals(b);
    }

    public Connection getConnection() throws SQLException {
        HikariDataSource ds = ensureDataSource();
        ensureMigrations(ds);
        return ds.getConnection();
    }

    /**
     * Lightweight readiness probe for {@code /q/health/ready}. Uses an existing pooled connection
     * without running DDL migrations on the probe path.
     */
    public boolean ping() {
        try {
            HikariDataSource ds = ensureDataSource();
            try (Connection conn = ds.getConnection();
                 Statement st = conn.createStatement();
                 ResultSet rs = st.executeQuery("SELECT 1")) {
                return rs.next();
            }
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
        initLock.lock();
        try {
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
            hc.setKeepaliveTime(300_000L);
            hc.setLeakDetectionThreshold(30_000L);
            hc.addDataSourceProperty("ApplicationName", "ecm-gateway");
            // PostgreSQL HA failover protection (prevents 15-minute TCP socket hangs on primary switchover)
            hc.addDataSourceProperty("connectTimeout", "5");
            hc.addDataSourceProperty("socketTimeout", "15");
            hc.addDataSourceProperty("tcpKeepAlive", "true");
            hc.addDataSourceProperty("options", "-c statement_timeout=15000 -c lock_timeout=5000");

            dataSource = new HikariDataSource(hc);
            LOG.info("Initialized HikariCP PostgreSQL pool (pool={}, maxPoolSize={}, minIdle={})",
                    hc.getPoolName(), hc.getMaximumPoolSize(), hc.getMinimumIdle());
            return dataSource;
        } finally {
            initLock.unlock();
        }
    }

    private void ensureMigrations(HikariDataSource ds) {
        if (migrationsApplied) {
            return;
        }
        initLock.lock();
        try {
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
            Flyway flyway = Flyway.configure(PostgresDataSourceProvider.class.getClassLoader())
                    .dataSource(ds)
                    .locations("classpath:db/migration")
                    .table("flyway_schema_history")
                    .baselineOnMigrate(true)
                    .baselineVersion("0")
                    .lockRetryCount(30)
                    .load();
            MigrateResult result = flyway.migrate();
            LOG.info("Flyway PostgreSQL schema migrations verified (applied={}, targetVersion={})",
                    result.migrationsExecuted, result.targetSchemaVersion);
            migrationsApplied = true;
        } catch (Exception e) {
            throw new IllegalStateException("Failed applying Flyway PostgreSQL schema migrations: " + e.getMessage(), e);
        } finally {
            initLock.unlock();
        }
    }

    public void closeQuietly() {
        initLock.lock();
        try {
            HikariDataSource ds = dataSource;
            dataSource = null;
            if (ds != null && !ds.isClosed()) {
                ds.close();
                LOG.info("Closed HikariCP PostgreSQL pool");
            }
        } finally {
            initLock.unlock();
        }
    }
}
