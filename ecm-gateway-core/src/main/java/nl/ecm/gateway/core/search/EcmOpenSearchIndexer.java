package nl.ecm.gateway.core.search;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.filenet.api.constants.AccessRight;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.NativeAclSyncPort;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.rbac.RoleDefinition;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Indexes ECM folders and documents (including IBM FileNet P8 5.7 native {@code AccessPermission}
 * ACLs via {@link NativeAclSyncPort} and full-text content via {@link DocumentTextExtractor})
 * into OpenSearch so {@code /api/v1/search} and OpenSearch Dashboards enforce real Document-Level
 * Security (DLS) and Field-Level Security (FLS).
 */
@ApplicationScoped
public class EcmOpenSearchIndexer {

    private static final Logger LOG = LoggerFactory.getLogger(EcmOpenSearchIndexer.class);
    private static final int MAX_REINDEX_NODES = 50_000;

    @Inject
    GatewayConfig config;

    @Inject
    OpenSearchClient openSearch;

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    AppStateStoreRegistry stateStoreRegistry;

    @Inject
    Instance<NativeAclSyncPort> nativeAclPorts;

    @Inject
    VirtualThreadExecutor virtualThreads;

    /**
     * Full or subtree crawl &amp; idempotent index into OpenSearch ({@code ecm-documents}).
     */
    public JsonObject reindexTree(GatewayPrincipal principal, DavPath rootPath) {
        if (!openSearch.isEnabled()) {
            return new JsonObject()
                    .put("ok", false)
                    .put("error", "OpenSearch integration is disabled (set gateway.opensearch.enabled=true)");
        }
        long startNs = System.nanoTime();
        openSearch.ensureIndex();

        FilteringDavRepository repo = repositoryRegistry.active();
        Optional<NativeAclSyncPort> nativeAcl = findNativeAclPort(repo.backendName());
        DavPath root = rootPath == null ? DavPath.ROOT : rootPath;

        int foldersIndexed = 0;
        int documentsIndexed = 0;
        int errors = 0;
        int visited = 0;

        Deque<DavPath> queue = new ArrayDeque<>();
        queue.add(root);

        while (!queue.isEmpty() && visited < MAX_REINDEX_NODES) {
            DavPath current = queue.poll();
            Optional<DavNode> nodeOpt;
            try {
                nodeOpt = repo.find(principal, current);
            } catch (Exception e) {
                errors++;
                continue;
            }
            if (nodeOpt.isEmpty()) {
                continue;
            }
            DavNode node = nodeOpt.get();
            if (isVirtualGeneratedFile(node)) {
                continue;
            }
            visited++;

            if (!current.isRoot()) {
                try {
                    boolean indexed = indexSingleNode(principal, repo, nativeAcl, node);
                    if (indexed) {
                        if (node.isCollection()) {
                            foldersIndexed++;
                        } else {
                            documentsIndexed++;
                        }
                    } else {
                        errors++;
                    }
                } catch (Exception e) {
                    errors++;
                    LOG.warn("Failed indexing {} into OpenSearch: {}", current, e.getMessage());
                }
            }

            if (node.isCollection()) {
                try {
                    for (DavNode child : repo.listChildren(principal, current)) {
                        if (!isVirtualGeneratedFile(child)) {
                            queue.add(child.path());
                        }
                    }
                } catch (Exception e) {
                    errors++;
                    LOG.warn("Failed listing children of {} during OpenSearch reindex: {}", current, e.getMessage());
                }
            }
        }

        openSearch.refreshIndex();
        long durationMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        LOG.info("OpenSearch reindex complete (backend={}, root={}, index={}, folders={}, documents={}, errors={}, ms={})",
                repo.backendName(), root.value(), openSearch.indexName(), foldersIndexed, documentsIndexed, errors, durationMs);

        return new JsonObject()
                .put("ok", true)
                .put("backend", repo.backendName())
                .put("indexName", openSearch.indexName())
                .put("rootPath", root.value())
                .put("foldersIndexed", foldersIndexed)
                .put("documentsIndexed", documentsIndexed)
                .put("errors", errors)
                .put("durationMs", durationMs);
    }

    /**
     * Best-effort asynchronous incremental indexing hook for live PUT/MKCOL/ACL updates.
     */
    public void indexNodeAsync(GatewayPrincipal principal, DavPath path) {
        if (!openSearch.isEnabled() || path == null || path.isRoot()) {
            return;
        }
        virtualThreads.execute(() -> {
            try {
                FilteringDavRepository repo = repositoryRegistry.active();
                Optional<DavNode> node = repo.find(principal, path);
                if (node.isPresent() && !isVirtualGeneratedFile(node.get())) {
                    indexSingleNode(principal, repo, findNativeAclPort(repo.backendName()), node.get());
                }
            } catch (Exception e) {
                LOG.debug("Async OpenSearch index skipped for {}: {}", path, e.getMessage());
            }
        });
    }

    public void deleteNodeAsync(DavPath path) {
        if (!openSearch.isEnabled() || path == null || path.isRoot()) {
            return;
        }
        virtualThreads.execute(() -> openSearch.deleteByPath(path));
    }

    /**
     * Asynchronously indexes a single file or entire folder subtree (used after WebDAV {@code COPY}).
     */
    public void indexTreeAsync(GatewayPrincipal principal, DavPath rootPath) {
        if (!openSearch.isEnabled() || rootPath == null || rootPath.isRoot()) {
            return;
        }
        virtualThreads.execute(() -> {
            try {
                reindexTree(principal, rootPath);
            } catch (Exception e) {
                LOG.debug("Async OpenSearch subtree index skipped for {}: {}", rootPath, e.getMessage());
            }
        });
    }

    /**
     * Asynchronously removes the old path (and any subtree entries) and re-indexes the moved
     * destination (used after WebDAV {@code MOVE} / folder rename).
     */
    public void moveNodeAsync(GatewayPrincipal principal, DavPath source, DavPath destination) {
        if (!openSearch.isEnabled() || source == null || destination == null) {
            return;
        }
        virtualThreads.execute(() -> {
            try {
                if (!source.isRoot()) {
                    openSearch.deleteByPath(source);
                }
                if (!destination.isRoot()) {
                    reindexTree(principal, destination);
                }
            } catch (Exception e) {
                LOG.debug("Async OpenSearch move sync skipped ({} -> {}): {}", source, destination, e.getMessage());
            }
        });
    }

    private boolean indexSingleNode(
            GatewayPrincipal principal,
            FilteringDavRepository repo,
            Optional<NativeAclSyncPort> nativeAclPort,
            DavNode node
    ) {
        Set<String> allowedPrincipals = new LinkedHashSet<>();
        Set<String> allowedGroups = new LinkedHashSet<>();
        Set<String> deniedPrincipals = new LinkedHashSet<>();
        Set<String> deniedGroups = new LinkedHashSet<>();

        // 1. Extract native IBM FileNet P8 AccessPermissions (ALLOW/DENY) when available
        boolean hadNativeAcl = false;
        if (nativeAclPort.isPresent()) {
            try {
                JsonObject nativeAcl = nativeAclPort.get().inspectNativeAcl(principal, node.path());
                JsonArray perms = nativeAcl.getJsonArray("permissions", new JsonArray());
                for (int i = 0; i < perms.size(); i++) {
                    JsonObject p = perms.getJsonObject(i);
                    if (p == null) {
                        continue;
                    }
                    hadNativeAcl = true;
                    String grantee = p.getString("granteeName", "");
                    String granteeType = p.getString("granteeType", "");
                    String accessType = p.getString("accessType", "");
                    int mask = p.getInteger("accessMask", 0);
                    // Require actual FileNet READ (0x1) or VIEW_CONTENT (0x80) bit; never treat arbitrary non-zero masks as read!
                    int readBits = AccessRight.READ_AS_INT | AccessRight.VIEW_CONTENT_AS_INT;
                    boolean hasRead = (mask & readBits) != 0;
                    if (!hasRead || grantee.isBlank()) {
                        continue;
                    }
                    boolean isDeny = accessType.toUpperCase(Locale.ROOT).contains("DENY");
                    classifyGrantee(grantee, granteeType, isDeny, allowedPrincipals, allowedGroups, deniedPrincipals, deniedGroups);
                }
            } catch (Exception e) {
                // Fail-closed: NEVER fall back to #AUTHENTICATED-USERS when native FileNet ACL inspection fails!
                LOG.warn("Skipping OpenSearch index for {} because native FileNet ACL inspection failed: {}",
                        node.path(), e.getMessage());
                return false;
            }
        }

        // 2. Also include Gateway AppStateStore RBAC ACL assignments (respecting expiry, depth, capabilities & explicitDeny)
        boolean hadGatewayAcl = false;
        if (stateStoreRegistry != null) {
            AppStateStore state = stateStoreRegistry.active();
            Map<String, RoleDefinition> roleIndex = new LinkedHashMap<>();
            for (RoleDefinition r : state.listRoles()) {
                roleIndex.put(r.roleId(), r);
            }
            Instant now = Instant.now();
            DavPath cursor = node.path();
            int hops = 0;
            while (cursor != null && hops < 64) {
                Optional<NodeAcl> aclOpt = state.findNodeAcl(cursor);
                if (aclOpt.isPresent()) {
                    hadGatewayAcl = true;
                    for (AclAssignment a : aclOpt.get().localAssignments()) {
                        if (a.isExpired(now) || !appliesAtDistance(a.inheritableDepth(), hops)) {
                            continue;
                        }
                        boolean deniesRead = a.explicitDeny().contains(EcmCapability.NODE_VIEW_META)
                                || (!node.isCollection() && a.explicitDeny().contains(EcmCapability.CONTENT_READ));
                        if (deniesRead) {
                            classifyGrantee(
                                    a.grantee(), a.granteeType().name(), true,
                                    allowedPrincipals, allowedGroups, deniedPrincipals, deniedGroups
                            );
                            continue;
                        }
                        RoleDefinition role = roleIndex.get(a.roleId());
                        boolean grantsMetaOrContent = a.extraAllow().contains(EcmCapability.NODE_VIEW_META)
                                || a.extraAllow().contains(EcmCapability.CONTENT_READ)
                                || (role != null && (node.isCollection()
                                        ? role.grantsFolder(EcmCapability.NODE_VIEW_META)
                                        : (role.grantsDocument(EcmCapability.NODE_VIEW_META)
                                                || role.grantsDocument(EcmCapability.CONTENT_READ))));
                        if (!grantsMetaOrContent) {
                            continue;
                        }
                        classifyGrantee(
                                a.grantee(), a.granteeType().name(), false,
                                allowedPrincipals, allowedGroups, deniedPrincipals, deniedGroups
                        );
                    }
                    if (!aclOpt.get().inheritFromParent()) {
                        break;
                    }
                }
                if (cursor.isRoot()) {
                    break;
                }
                cursor = cursor.parent();
                hops++;
            }
        }

        // Fallback ONLY for non-native backends (e.g. local sandbox) with zero configured ACLs
        if (nativeAclPort.isEmpty() && !hadNativeAcl && !hadGatewayAcl
                && allowedPrincipals.isEmpty() && allowedGroups.isEmpty()) {
            allowedPrincipals.add("#AUTHENTICATED-USERS");
        }

        // 3. Extract document full-text content safely (capped by maxTextExtractBytes)
        String extractedText = "";
        if (node instanceof DavDocument doc && doc.contentLength() > 0) {
            long cap = config != null && config.opensearch() != null
                    ? config.opensearch().maxTextExtractBytes()
                    : 10 * 1024 * 1024L;
            try (DavContentStream stream = repo.openContent(principal, node.path())) {
                extractedText = DocumentTextExtractor.extract(
                        doc.displayName(), doc.contentType(), stream.stream(), cap
                );
            } catch (Exception e) {
                LOG.debug("Skipped text extraction for {}: {}", node.path(), e.getMessage());
            }
        }

        // 4. Build OpenSearch document matching roles.yml DLS/FLS schema
        Map<DavPropertyName, String> props = node.customProperties() == null ? Map.of() : node.customProperties();
        String owner = findProp(props, "Owner");
        String creator = findProp(props, "Creator");
        if (owner != null && !owner.isBlank()) {
            allowedPrincipals.add("user:" + extractShortName(owner));
        }

        JsonObject docJson = new JsonObject()
                .put("id", node.id())
                .put("path", node.path().value())
                .put("parentPath", node.path().parent().value())
                .put("name", node.displayName())
                .put("nodeType", node.isCollection() ? "folder" : "document")
                .put("backend", repo.backendName())
                .put("lastModifiedAt", (node.lastModifiedAt() == null ? Instant.now() : node.lastModifiedAt()).toString())
                .put("allowed_principals", toJsonArray(allowedPrincipals))
                .put("allowed_groups", toJsonArray(allowedGroups))
                .put("denied_principals", toJsonArray(deniedPrincipals))
                .put("denied_groups", toJsonArray(deniedGroups));

        if (node instanceof DavDocument doc) {
            docJson.put("contentType", doc.contentType())
                    .put("sizeBytes", doc.contentLength())
                    .put("versionLabel", doc.versionLabel());
        } else {
            docJson.put("contentType", "")
                    .put("sizeBytes", 0L)
                    .put("versionLabel", "");
        }

        putIfNonBlank(docJson, "owner", owner);
        putIfNonBlank(docJson, "creator", creator);
        putIfNonBlank(docJson, "zaakNummer", findProp(props, "ZaakNummer"));
        putIfNonBlank(docJson, "documentType", findProp(props, "DocumentType"));
        putIfNonBlank(docJson, "vertrouwelijkheid", findProp(props, "Vertrouwelijkheid"));
        putIfNonBlank(docJson, "documentStatus", findProp(props, "DocumentStatus"));
        putIfNonBlank(docJson, "folderType", findProp(props, "folderType"));
        if (!extractedText.isBlank()) {
            docJson.put("content_text", extractedText);
        }

        String docId = stableDocId(repo.backendName(), node);
        return openSearch.indexDocument(docId, docJson);
    }

    private static boolean appliesAtDistance(Integer inheritableDepth, int hops) {
        if (hops <= 0 || inheritableDepth == null) {
            return true;
        }
        if (inheritableDepth == 0) {
            return false;
        }
        return inheritableDepth < 0 || hops <= inheritableDepth;
    }

    private static void classifyGrantee(
            String grantee,
            String granteeType,
            boolean isDeny,
            Set<String> allowedPrincipals,
            Set<String> allowedGroups,
            Set<String> deniedPrincipals,
            Set<String> deniedGroups
    ) {
        String trimmed = grantee.trim();
        if (trimmed.equalsIgnoreCase("#AUTHENTICATED-USERS")
                || trimmed.toUpperCase(Locale.ROOT).startsWith("#REALM-USERS")
                || "*".equals(trimmed)
                || "everyone".equalsIgnoreCase(trimmed)) {
            if (isDeny) {
                deniedPrincipals.add("#AUTHENTICATED-USERS");
            } else {
                allowedPrincipals.add("#AUTHENTICATED-USERS");
            }
            return;
        }
        String shortName = extractShortName(trimmed);
        if (shortName.isBlank()) {
            return;
        }
        boolean isGroup = granteeType != null && granteeType.toUpperCase(Locale.ROOT).contains("GROUP");
        if (!isGroup && trimmed.toLowerCase(Locale.ROOT).contains("ou=groups")) {
            isGroup = true;
        }
        if (isDeny) {
            if (isGroup) {
                deniedPrincipals.add("group:" + shortName);
                deniedPrincipals.add("group:" + shortName.toLowerCase(Locale.ROOT));
                addGroupVariants(shortName, deniedGroups);
            } else {
                deniedPrincipals.add("user:" + shortName);
                deniedPrincipals.add("user:" + shortName.toLowerCase(Locale.ROOT));
            }
        } else if (isGroup) {
            addGroupVariants(shortName, allowedGroups);
        } else {
            allowedPrincipals.add("user:" + shortName);
            allowedPrincipals.add("user:" + shortName.toLowerCase(Locale.ROOT));
        }
    }

    private static void addGroupVariants(String rawGroup, Set<String> out) {
        String shortName = extractShortName(rawGroup);
        if (!shortName.isBlank()) {
            out.add(shortName);
            out.add("/" + shortName);
        }
    }

    private static String extractShortName(String dnOrName) {
        String s = dnOrName.trim();
        if (s.startsWith("/")) {
            s = s.substring(1);
        }
        if (s.regionMatches(true, 0, "cn=", 0, 3)) {
            int comma = s.indexOf(',');
            return comma > 3 ? s.substring(3, comma).trim() : s.substring(3).trim();
        }
        int at = s.indexOf('@');
        if (at > 0) {
            return s.substring(0, at).trim();
        }
        return s;
    }

    private Optional<NativeAclSyncPort> findNativeAclPort(String backendName) {
        if (nativeAclPorts == null || backendName == null) {
            return Optional.empty();
        }
        for (NativeAclSyncPort port : nativeAclPorts) {
            if (port.backendName().equalsIgnoreCase(backendName)) {
                return Optional.of(port);
            }
        }
        return Optional.empty();
    }

    private static String findProp(Map<DavPropertyName, String> props, String localName) {
        for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
            if (e.getKey() != null && localName.equalsIgnoreCase(e.getKey().localName()) && e.getValue() != null) {
                return e.getValue();
            }
        }
        return null;
    }

    private static void putIfNonBlank(JsonObject target, String key, String value) {
        if (value != null && !value.isBlank()) {
            target.put(key, value.trim());
        }
    }

    private static JsonArray toJsonArray(Set<String> values) {
        JsonArray arr = new JsonArray();
        values.forEach(arr::add);
        return arr;
    }

    private static boolean isVirtualGeneratedFile(DavNode node) {
        return node.customProperties() != null
                && "true".equalsIgnoreCase(node.customProperties().get(FolderWritePolicy.PROP_INTERNAL_VIRTUAL_INFO));
    }

    private static String stableDocId(String backend, DavNode node) {
        String seed = backend + ":" + (node.id() != null && !node.id().isBlank() ? node.id() : node.path().value());
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(seed.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest).substring(0, 32);
        } catch (Exception e) {
            return Integer.toHexString(seed.hashCode());
        }
    }
}
