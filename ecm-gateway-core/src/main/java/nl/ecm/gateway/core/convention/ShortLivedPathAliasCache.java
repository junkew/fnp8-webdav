package nl.ecm.gateway.core.convention;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.enterprise.context.ApplicationScoped;
import nl.ecm.gateway.core.domain.DavPath;

/**
 * Prefix-aware alias map ({@code rawPrefixedPath -> cleanCanonicalPath}) that keeps Windows Explorer
 * working seamlessly after a {@code MKCOL}, {@code PUT}, or {@code MOVE} strips a smart naming prefix
 * (e.g. {@code /@pdf Facturen -> /Facturen}) even before the user presses {@code F5}.
 *
 * <p>Resolves both exact paths ({@code /@pdf Facturen}) and descendant paths
 * ({@code /@pdf Facturen/desktop.ini}, {@code /@pdf Facturen/rekening.pdf}) for the duration of a
 * normal Explorer working session.
 */
@ApplicationScoped
public class ShortLivedPathAliasCache {

    private static final Duration DEFAULT_TTL = Duration.ofSeconds(15);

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
        aliases.entrySet().removeIf(e ->
                aliasPath.equals(e.getKey()) || aliasPath.isAncestorOf(e.getKey()));
    }

    public void invalidateCanonical(DavPath canonicalPath) {
        if (canonicalPath == null) {
            return;
        }
        aliases.entrySet().removeIf(e -> {
            DavPath target = e.getValue().canonicalPath();
            return canonicalPath.equals(target) || canonicalPath.isAncestorOf(target);
        });
    }

    public void clear() {
        aliases.clear();
    }

    private Optional<DavPath> lookupActive(DavPath path) {
        AliasEntry entry = aliases.get(path);
        if (entry == null) {
            return Optional.empty();
        }
        if (Instant.now().isAfter(entry.expiresAt())) {
            aliases.remove(path, entry);
            return Optional.empty();
        }
        return Optional.of(entry.canonicalPath());
    }

    private void cleanupExpired() {
        Instant now = Instant.now();
        aliases.entrySet().removeIf(e -> now.isAfter(e.getValue().expiresAt()));
    }
}
