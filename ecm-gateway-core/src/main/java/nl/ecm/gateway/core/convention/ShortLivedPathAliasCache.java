package nl.ecm.gateway.core.convention;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Prefix-aware alias map ({@code rawPrefixedPath -> cleanCanonicalPath}) that keeps Windows Explorer
 * working seamlessly after a {@code MKCOL}, {@code PUT}, or {@code MOVE} strips a smart naming prefix
 * (e.g. {@code /@pdf Facturen -> /Facturen}) even before the user presses {@code F5}.
 *
 * <p>Uses bounded Caffeine cache locally and automatically persists aliases in PostgreSQL
 * ({@code ecm_path_aliases}) when multi-pod PostgreSQL state is active.
 */
@ApplicationScoped
public class ShortLivedPathAliasCache {

    private static final Logger LOG = LoggerFactory.getLogger(ShortLivedPathAliasCache.class);
    private static final Duration DEFAULT_TTL = Duration.ofSeconds(15);
    private static final int MAX_LOCAL_ENTRIES = 4096;

    private record AliasEntry(DavPath canonicalPath, Instant expiresAt) {
    }

    private final PostgresDataSourceProvider postgresProvider;

    @Inject
    public ShortLivedPathAliasCache(PostgresDataSourceProvider postgresProvider) {
        this.postgresProvider = postgresProvider;
    }

    private final Cache<DavPath, AliasEntry> localAliases = Caffeine.newBuilder()
            .maximumSize(MAX_LOCAL_ENTRIES)
            .expireAfterWrite(DEFAULT_TTL)
            .build();

    public void register(DavPath aliasPath, DavPath canonicalPath) {
        if (aliasPath == null || canonicalPath == null || aliasPath.equals(canonicalPath)) {
            return;
        }
        Instant expiresAt = Instant.now().plus(DEFAULT_TTL);
        localAliases.put(aliasPath, new AliasEntry(canonicalPath, expiresAt));
        if (isClusteredPostgres()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("""
                         INSERT INTO ecm_path_aliases (alias_path, canonical_path, expires_at)
                         VALUES (?, ?, NOW() + (? * INTERVAL '1 second'))
                         ON CONFLICT (alias_path) DO UPDATE
                         SET canonical_path = EXCLUDED.canonical_path,
                             expires_at = EXCLUDED.expires_at
                         """)) {
                ps.setString(1, aliasPath.value());
                ps.setString(2, canonicalPath.value());
                ps.setLong(3, DEFAULT_TTL.toSeconds());
                ps.executeUpdate();
            } catch (Exception e) {
                LOG.debug("Could not persist cluster path alias {} -> {}: {}", aliasPath, canonicalPath, e.getMessage());
            }
        }
    }

    public Optional<DavPath> resolve(DavPath requestedPath) {
        if (requestedPath == null || requestedPath.isRoot()) {
            return Optional.empty();
        }
        Optional<DavPath> exact = lookupActive(requestedPath);
        if (exact.isPresent()) {
            return exact;
        }

        // Prefix-aware ancestor walk: /@pdf Facturen/sub/file.pdf -> /Facturen/sub/file.pdf
        List<String> trailingSegments = new ArrayList<>();
        DavPath cursor = requestedPath;
        while (!cursor.isRoot()) {
            trailingSegments.add(cursor.name());
            cursor = cursor.parent();
            if (cursor.isRoot()) {
                break;
            }
            Optional<DavPath> ancestorCanonical = lookupActive(cursor);
            if (ancestorCanonical.isPresent()) {
                DavPath resolved = ancestorCanonical.get();
                for (int i = trailingSegments.size() - 1; i >= 0; i--) {
                    resolved = resolved.resolve(trailingSegments.get(i));
                }
                return Optional.of(resolved);
            }
        }
        return Optional.empty();
    }

    public void removeAlias(DavPath aliasPath) {
        if (aliasPath == null) {
            return;
        }
        localAliases.asMap().keySet().removeIf(k -> aliasPath.equals(k) || aliasPath.isAncestorOf(k));
        if (isClusteredPostgres()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "DELETE FROM ecm_path_aliases WHERE alias_path = ? OR alias_path LIKE ? ESCAPE '\\'")) {
                ps.setString(1, aliasPath.value());
                ps.setString(2, escapeLike(aliasPath.value()) + "/%");
                ps.executeUpdate();
            } catch (Exception e) {
                LOG.debug("Could not remove cluster path alias {}: {}", aliasPath, e.getMessage());
            }
        }
    }

    public void invalidateCanonical(DavPath canonicalPath) {
        if (canonicalPath == null) {
            return;
        }
        localAliases.asMap().entrySet().removeIf(e -> {
            DavPath target = e.getValue().canonicalPath();
            return canonicalPath.equals(target) || canonicalPath.isAncestorOf(target);
        });
        if (isClusteredPostgres()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "DELETE FROM ecm_path_aliases WHERE canonical_path = ? OR canonical_path LIKE ? ESCAPE '\\'")) {
                ps.setString(1, canonicalPath.value());
                ps.setString(2, escapeLike(canonicalPath.value()) + "/%");
                ps.executeUpdate();
            } catch (Exception e) {
                LOG.debug("Could not invalidate cluster canonical alias {}: {}", canonicalPath, e.getMessage());
            }
        }
    }

    public void clear() {
        localAliases.invalidateAll();
    }

    private Optional<DavPath> lookupActive(DavPath path) {
        AliasEntry entry = localAliases.getIfPresent(path);
        if (entry != null) {
            if (Instant.now().isAfter(entry.expiresAt())) {
                localAliases.invalidate(path);
            } else {
                return Optional.of(entry.canonicalPath());
            }
        }
        if (isClusteredPostgres()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "SELECT canonical_path, expires_at FROM ecm_path_aliases WHERE alias_path = ? AND expires_at > NOW()")) {
                ps.setString(1, path.value());
                try (ResultSet rs = ps.executeQuery()) {
                    if (rs.next()) {
                        DavPath canonical = DavPath.of(rs.getString(1));
                        Instant exp = rs.getTimestamp(2).toInstant();
                        localAliases.put(path, new AliasEntry(canonical, exp));
                        return Optional.of(canonical);
                    }
                }
            } catch (Exception e) {
                LOG.debug("Could not look up cluster path alias {}: {}", path, e.getMessage());
            }
        }
        return Optional.empty();
    }

    private boolean isClusteredPostgres() {
        return postgresProvider != null && postgresProvider.isPostgresStateActive();
    }

    private static String escapeLike(String raw) {
        return raw.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_");
    }
}
