package nl.ecm.gateway.core.service;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.state.AppStateStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Cohesive collaborator handling backend-agnostic {@code ecm_node_metadata} overlay reads (single
 * and batched), writes, deletes, and subtree moves for {@link FilteringDavRepository}.
 */
final class NodeMetadataOverlaySupport {

    private static final Logger LOG = LoggerFactory.getLogger(NodeMetadataOverlaySupport.class);

    private final AppStateStore store;

    NodeMetadataOverlaySupport(AppStateStore store) {
        this.store = store;
    }

    DavNode mergeOverlay(DavNode node) {
        if (store == null || node == null) {
            return node;
        }
        Map<String, String> overlay = store.findNodeMetadata(node.path());
        return applyOverlay(node, overlay);
    }

    /**
     * Merges overlays for an entire folder listing using a single batched {@code AppStateStore}
     * lookup ({@code WHERE node_path = ANY(?)} on PostgreSQL) instead of N+1 per-child queries.
     */
    List<DavNode> mergeOverlays(List<DavNode> nodes) {
        if (store == null || nodes == null || nodes.isEmpty()) {
            return nodes == null ? List.of() : nodes;
        }
        List<DavPath> paths = new ArrayList<>(nodes.size());
        for (DavNode n : nodes) {
            if (n != null && n.path() != null) {
                paths.add(n.path());
            }
        }
        Map<DavPath, Map<String, String>> batch = store.findNodeMetadataBatch(paths);
        if (batch.isEmpty()) {
            return nodes;
        }
        List<DavNode> enriched = new ArrayList<>(nodes.size());
        for (DavNode n : nodes) {
            if (n == null) {
                continue;
            }
            Map<String, String> overlay = batch.get(n.path());
            enriched.add(overlay == null || overlay.isEmpty() ? n : applyOverlay(n, overlay));
        }
        return enriched;
    }

    void persistOverlayUpdates(DavPath path, List<DavPropertyUpdate> updates) {
        if (store == null || path == null || updates == null || updates.isEmpty()) {
            return;
        }
        try {
            Map<String, String> current = new LinkedHashMap<>(store.findNodeMetadata(path));
            boolean changed = false;
            for (DavPropertyUpdate u : updates) {
                if (u == null || u.name() == null) {
                    continue;
                }
                String ns = u.name().namespaceUri();
                // Persist folder policy, icons, and ECM convention metadata (skip ephemeral Win32 timestamps)
                if ("urn:schemas-microsoft-com:".equals(ns)) {
                    continue;
                }
                String key = ns + "|" + u.name().localName();
                if (u.operation() == DavPropertyUpdate.Operation.REMOVE || u.value() == null) {
                    changed |= current.remove(key) != null;
                } else {
                    String prev = current.put(key, u.value());
                    if (!u.value().equals(prev)) {
                        changed = true;
                    }
                }
            }
            if (changed) {
                store.saveNodeMetadata(path, current);
            }
        } catch (Exception e) {
            LOG.debug("Skipped persisting metadata overlay for {}: {}", path, e.getMessage());
        }
    }

    void deleteOverlay(DavPath path) {
        if (store == null || path == null) {
            return;
        }
        try {
            store.deleteNodeMetadata(path);
        } catch (Exception e) {
            LOG.debug("Skipped deleting metadata overlay for {}: {}", path, e.getMessage());
        }
    }

    void moveOverlay(DavPath source, DavPath destination) {
        if (store == null || source == null || destination == null || source.equals(destination)) {
            return;
        }
        try {
            store.moveNodeMetadata(source, destination);
        } catch (Exception e) {
            LOG.debug("Skipped moving metadata overlay {} -> {}: {}", source, destination, e.getMessage());
        }
    }

    private static DavNode applyOverlay(DavNode node, Map<String, String> overlay) {
        if (overlay == null || overlay.isEmpty()) {
            return node;
        }
        Map<DavPropertyName, String> merged = new LinkedHashMap<>();
        if (node.customProperties() != null) {
            merged.putAll(node.customProperties());
        }
        for (Map.Entry<String, String> e : overlay.entrySet()) {
            int sep = e.getKey().indexOf('|');
            if (sep > 0 && sep + 1 < e.getKey().length()) {
                DavPropertyName propName = new DavPropertyName(
                        e.getKey().substring(0, sep),
                        e.getKey().substring(sep + 1)
                );
                merged.putIfAbsent(propName, e.getValue());
            }
        }
        if (node instanceof DavCollection col) {
            return new DavCollection(
                    col.path(), col.id(), col.displayName(),
                    col.createdAt(), col.lastModifiedAt(), col.etag(), merged
            );
        }
        if (node instanceof DavDocument doc) {
            return new DavDocument(
                    doc.path(), doc.id(), doc.displayName(), doc.contentType(), doc.contentLength(),
                    doc.createdAt(), doc.lastModifiedAt(), doc.etag(), doc.versionLabel(), doc.checkedOut(), merged
            );
        }
        return node;
    }
}
