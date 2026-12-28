package nl.ecm.gateway.core.port;

import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import nl.ecm.gateway.core.domain.ChildQueryHint;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;

/**
 * Primary Hexagonal Storage Port for ECM backends (IBM FileNet P8, Local Filesystem sandbox,
 * In-Memory test backend, and future adapters such as OpenText Content Server / Extended ECM).
 *
 * <p>Implementations are discovered automatically as CDI beans by {@code RepositoryRegistry}.
 */
public interface DavRepository {

    /**
     * Canonical backend identifier (e.g. {@code filenet}, {@code filesystem}, {@code memory}, {@code opentext}).
     */
    String backendName();

    /**
     * Optional aliases accepted in {@code gateway.backend} (e.g. {@code p8} for {@code filenet}).
     */
    default Set<String> aliases() {
        return Set.of();
    }

    boolean isReadOnly();

    VersioningPolicy versioningPolicy();

    Optional<DavNode> find(GatewayPrincipal principal, DavPath path);

    /**
     * Resolves a folder or document by its backend-assigned unique identifier (e.g. FileNet GUID
     * with or without curly braces, or {@code "root"} for the root collection).
     *
     * <p>Backends with native ID lookup (such as FileNet P8) should override this method to avoid
     * traversing the hierarchy.
     */
    default Optional<DavNode> findById(GatewayPrincipal principal, String id) {
        String target = normalizeNodeId(id);
        if (target.isEmpty()) {
            return Optional.empty();
        }
        if ("root".equalsIgnoreCase(target)) {
            return find(principal, DavPath.ROOT);
        }
        Deque<DavPath> queue = new ArrayDeque<>();
        queue.add(DavPath.ROOT);
        int visited = 0;
        while (!queue.isEmpty() && visited < 5_000) {
            DavPath current = queue.poll();
            Optional<DavNode> nodeOpt = find(principal, current);
            if (nodeOpt.isEmpty()) {
                continue;
            }
            visited++;
            DavNode node = nodeOpt.get();
            if (normalizeNodeId(node.id()).equalsIgnoreCase(target)) {
                return Optional.of(node);
            }
            if (node.isCollection()) {
                for (DavNode child : listChildren(principal, current)) {
                    visited++;
                    if (normalizeNodeId(child.id()).equalsIgnoreCase(target)) {
                        return Optional.of(child);
                    }
                    if (child.isCollection() && visited < 5_000) {
                        queue.add(child.path());
                    }
                }
            }
        }
        return Optional.empty();
    }

    /**
     * Lists nodes under {@code rootPath} modified at or after {@code since} (inclusive), ordered by
     * {@code lastModifiedAt} ascending, bounded by {@code maxItems}. Powers OData / Microsoft Graph
     * {@code delta} queries.
     */
    default List<DavNode> listModifiedSince(
            GatewayPrincipal principal,
            DavPath rootPath,
            Instant since,
            int maxItems
    ) {
        DavPath start = rootPath == null ? DavPath.ROOT : rootPath;
        int cap = Math.max(1, Math.min(maxItems, 2_000));
        List<DavNode> results = new ArrayList<>();
        Deque<DavPath> queue = new ArrayDeque<>();
        queue.add(start);
        int scanned = 0;
        while (!queue.isEmpty() && scanned < 5_000) {
            DavPath folderPath = queue.poll();
            Optional<DavNode> folderOpt = find(principal, folderPath);
            if (folderOpt.isEmpty()) {
                continue;
            }
            DavNode folderNode = folderOpt.get();
            scanned++;
            if (since == null || (folderNode.lastModifiedAt() != null && !folderNode.lastModifiedAt().isBefore(since))) {
                results.add(folderNode);
            }
            if (!folderNode.isCollection()) {
                continue;
            }
            for (DavNode child : listChildren(principal, folderPath)) {
                scanned++;
                if (child.isCollection() && scanned < 5_000) {
                    queue.add(child.path());
                } else if (since == null || (child.lastModifiedAt() != null && !child.lastModifiedAt().isBefore(since))) {
                    results.add(child);
                }
            }
        }
        results.sort(Comparator.comparing(
                n -> n.lastModifiedAt() == null ? Instant.EPOCH : n.lastModifiedAt()));
        return results.size() > cap ? List.copyOf(results.subList(0, cap)) : List.copyOf(results);
    }

    /**
     * Strips surrounding FileNet curly braces ({@code {...}}) and whitespace so ID comparisons work
     * consistently across WebDAV, OData v4, Microsoft Graph, and SharePoint clients.
     */
    static String normalizeNodeId(String rawId) {
        if (rawId == null) {
            return "";
        }
        String s = rawId.trim();
        if (s.startsWith("{") && s.endsWith("}") && s.length() > 2) {
            s = s.substring(1, s.length() - 1).trim();
        }
        return s;
    }

    List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath);

    /**
     * Lists direct children of {@code collectionPath} using an optional server-side
     * {@link ChildQueryHint} push-down (e.g. IBM FileNet P8 {@code SearchSQL INFOLDER + LIKE}).
     * Backends without native server-side filtering inherit the default {@link #listChildren} fallback.
     */
    default List<DavNode> queryChildren(
            GatewayPrincipal principal,
            DavPath collectionPath,
            ChildQueryHint hint
    ) {
        return listChildren(principal, collectionPath);
    }

    DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath);

    DavDocument putDocument(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType,
            String heldLockToken
    );

    DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath);

    void delete(GatewayPrincipal principal, DavPath path);

    void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite);

    void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite);

    Map<DavPropertyName, Integer> updateProperties(
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    );
}
