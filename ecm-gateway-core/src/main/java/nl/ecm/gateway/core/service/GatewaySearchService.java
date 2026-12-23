package nl.ecm.gateway.core.service;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchHit;
import nl.ecm.gateway.core.domain.SearchResult;
import nl.ecm.gateway.core.port.NodeSearchPort;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.search.OpenSearchClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Unified server-side search orchestrator: delegates to a backend-native {@link NodeSearchPort}
 * when available (e.g. IBM FileNet P8 {@code SearchSQL}), and otherwise executes an ultra-fast
 * in-process BFS scan over {@link FilteringDavRepository} respecting visibility policies, virtual
 * file suppression, and optional RBAC {@code NODE_VIEW_META} enforcement.
 */
@ApplicationScoped
public class GatewaySearchService {

    private static final Logger LOG = LoggerFactory.getLogger(GatewaySearchService.class);
    private static final int MAX_SCAN_NODES = 25_000;

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    Instance<NodeSearchPort> nativeSearchPorts;

    @Inject
    OpenSearchClient openSearchClient;

    @Inject
    EffectivePermissionEvaluator permissionEvaluator;

    @Inject
    GatewayConfig config;

    public SearchResult search(
            GatewayPrincipal principal,
            DavPath basePath,
            String rawQuery,
            String typeFilter,
            int limit
    ) {
        String query = rawQuery == null ? "" : rawQuery.trim();
        DavPath root = basePath == null ? DavPath.ROOT : basePath;
        int cappedLimit = Math.max(1, Math.min(limit, 200));

        if (query.isEmpty()) {
            return new SearchResult("", root.value(), "none", 0L, 0, false, List.of());
        }

        if (openSearchClient != null && openSearchClient.isEnabled()) {
            try {
                SearchResult osRes = openSearchClient.search(principal, root, query, typeFilter, cappedLimit);
                return filterByRbacIfEnforced(principal, osRes);
            } catch (Exception e) {
                LOG.warn("OpenSearch query failed, falling back to ECM native search: {}", e.getMessage());
            }
        }

        FilteringDavRepository repo = repositoryRegistry.active();
        for (NodeSearchPort port : nativeSearchPorts) {
            if (port.backendName().equalsIgnoreCase(repo.backendName())) {
                SearchResult nativeRes = port.search(principal, root, query, typeFilter, cappedLimit);
                return filterByRbacIfEnforced(principal, nativeRes);
            }
        }

        return treeScanSearch(repo, principal, root, query, typeFilter, cappedLimit);
    }

    private SearchResult treeScanSearch(
            FilteringDavRepository repo,
            GatewayPrincipal principal,
            DavPath root,
            String query,
            String typeFilter,
            int limit
    ) {
        long startNs = System.nanoTime();
        String needle = query.toLowerCase(Locale.ROOT);
        boolean wantFolders = !"document".equalsIgnoreCase(typeFilter);
        boolean wantDocuments = !"folder".equalsIgnoreCase(typeFilter);

        List<SearchHit> hits = new ArrayList<>();
        Deque<DavPath> queue = new ArrayDeque<>();
        queue.add(root);
        int scanned = 0;
        boolean truncated = false;

        while (!queue.isEmpty()) {
            DavPath folderPath = queue.poll();
            List<DavNode> children;
            try {
                children = repo.listChildren(principal, folderPath);
            } catch (Exception e) {
                continue;
            }
            for (DavNode child : children) {
                scanned++;
                if (scanned > MAX_SCAN_NODES) {
                    truncated = true;
                    break;
                }
                if (isVirtualGeneratedFile(child)) {
                    continue;
                }
                if (config.rbac().enforce() && !isVisibleByRbac(principal, child)) {
                    continue;
                }
                if (child.isCollection()) {
                    queue.add(child.path());
                }

                boolean typeAllowed = child.isCollection() ? wantFolders : wantDocuments;
                if (typeAllowed) {
                    String matchedIn = findMatchLocation(child, needle);
                    if (matchedIn != null) {
                        hits.add(toSearchHit(child, matchedIn));
                        if (hits.size() >= limit) {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
            if (truncated) {
                break;
            }
        }

        long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        return new SearchResult(
                query,
                root.value(),
                "gateway-tree-scan",
                elapsedMs,
                scanned,
                truncated,
                List.copyOf(hits)
        );
    }

    private SearchResult filterByRbacIfEnforced(GatewayPrincipal principal, SearchResult result) {
        if (!config.rbac().enforce() || result.hits().isEmpty()) {
            return result;
        }
        List<SearchHit> allowed = new ArrayList<>(result.hits().size());
        for (SearchHit hit : result.hits()) {
            EffectivePermissions perms = permissionEvaluator.evaluate(principal, DavPath.of(hit.path()));
            if (!perms.aclConfiguredOnHierarchy() && !config.rbac().denyByDefault()) {
                allowed.add(hit);
            } else if (perms.allows(EcmCapability.NODE_VIEW_META, hit.collection())) {
                allowed.add(hit);
            }
        }
        return new SearchResult(
                result.query(),
                result.basePath(),
                result.engine(),
                result.durationMs(),
                result.scannedNodes(),
                result.truncated(),
                List.copyOf(allowed)
        );
    }

    private boolean isVisibleByRbac(GatewayPrincipal principal, DavNode node) {
        EffectivePermissions perms = permissionEvaluator.evaluate(principal, node.path());
        if (!perms.aclConfiguredOnHierarchy() && !config.rbac().denyByDefault()) {
            return true;
        }
        return perms.allows(EcmCapability.NODE_VIEW_META, node.isCollection());
    }

    private static boolean isVirtualGeneratedFile(DavNode node) {
        return node.customProperties() != null
                && "true".equalsIgnoreCase(node.customProperties().get(FolderWritePolicy.PROP_INTERNAL_VIRTUAL_INFO));
    }

    private static String findMatchLocation(DavNode node, String needle) {
        if (node.displayName() != null && node.displayName().toLowerCase(Locale.ROOT).contains(needle)) {
            return "name";
        }
        if (node.path().value().toLowerCase(Locale.ROOT).contains(needle)) {
            return "path";
        }
        if (node.customProperties() != null) {
            for (Map.Entry<DavPropertyName, String> e : node.customProperties().entrySet()) {
                if (e.getValue() != null && e.getValue().toLowerCase(Locale.ROOT).contains(needle)) {
                    return "metadata:" + e.getKey().localName();
                }
            }
        }
        return null;
    }

    private static SearchHit toSearchHit(DavNode node, String matchedIn) {
        Map<String, String> props = new LinkedHashMap<>();
        if (node.customProperties() != null) {
            for (Map.Entry<DavPropertyName, String> e : node.customProperties().entrySet()) {
                if (!FolderWritePolicy.INTERNAL_NAMESPACE.equals(e.getKey().namespaceUri())) {
                    props.put(e.getKey().localName(), e.getValue());
                }
            }
        }
        if (node instanceof DavDocument doc) {
            return new SearchHit(
                    doc.id(),
                    doc.path().value(),
                    doc.path().parent().value(),
                    doc.displayName(),
                    false,
                    doc.contentType(),
                    doc.contentLength(),
                    doc.versionLabel(),
                    doc.lastModifiedAt(),
                    matchedIn,
                    props
            );
        }
        return new SearchHit(
                node.id(),
                node.path().value(),
                node.path().parent().value(),
                node.displayName(),
                true,
                "",
                0L,
                "",
                node.lastModifiedAt(),
                matchedIn,
                props
        );
    }
}
