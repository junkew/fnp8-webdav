package nl.ecm.gateway.core.convention;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavPath;

/**
 * Short-lived alias map ({@code rawPrefixedPath -> cleanCanonicalPath}) that keeps Windows Explorer
 * happy right after a {@code MKCOL} or {@code MOVE} strips a smart naming prefix (e.g.
 * {@code /@structuur Klanten -> /Klanten}).
 *
 * <p>Windows Mini-Redirector immediately sends {@code PROPFIND} / {@code PROPPATCH} on the raw
 * prefixed URL right after {@code MOVE}. Serving that follow-up from this short-lived alias avoids
 * a spurious {@code 404 Not Found} popup while directory refreshes ({@code F5}) show the clean name.
 */
@ApplicationScoped
public class ShortLivedPathAliasCache {

    private static final Duration DEFAULT_TTL = Duration.ofSeconds(12);

    private record AliasEntry(DavPath canonicalPath, Instant expiresAt) {
    }

    private final ConcurrentHashMap<DavPath, AliasEntry> aliases = new ConcurrentHashMap<>();

    public void register(DavPath aliasPath, DavPath canonicalPath) {
        if (aliasPath == null || canonicalPath == null || aliasPath.equals(canonicalPath)) {
            return;
        }
        cleanupExpired();
        aliases.put(aliasPath, new AliasEntry(canonicalPath, Instant.now().plus(DEFAULT_TTL)));
    }

    public Optional<DavPath> resolve(DavPath requestedPath) {
        if (requestedPath == null) {
            return Optional.empty();
        }
        AliasEntry entry = aliases.get(requestedPath);
        if (entry == null) {
            return Optional.empty();
        }
        if (Instant.now().isAfter(entry.expiresAt())) {
            aliases.remove(requestedPath, entry);
            return Optional.empty();
        }
        return Optional.of(entry.canonicalPath());
    }

    public void clear() {
        aliases.clear();
    }

    private void cleanupExpired() {
        Instant now = Instant.now();
        aliases.entrySet().removeIf(e -> now.isAfter(e.getValue().expiresAt()));
    }
}
