package nl.ecm.gateway.backend.filenet;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.List;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.filenet.api.admin.ClassDefinition;
import com.filenet.api.admin.CmElasticSearchCluster;
import com.filenet.api.admin.CmElasticSearchIndex;
import com.filenet.api.admin.CmElasticSearchIndexArea;
import com.filenet.api.admin.IndexJob;
import com.filenet.api.admin.IndexJobClassItem;
import com.filenet.api.admin.PropertyDefinition;
import com.filenet.api.admin.PropertyDefinitionString;
import com.filenet.api.admin.Site;
import com.filenet.api.collection.CmElasticSearchClusterSet;
import com.filenet.api.collection.CmElasticSearchIndexList;
import com.filenet.api.collection.CmQueueSweepSet;
import com.filenet.api.collection.IndependentObjectSet;
import com.filenet.api.collection.IndexAreaSet;
import com.filenet.api.collection.IndexJobItemList;
import com.filenet.api.collection.PropertyDefinitionList;
import com.filenet.api.collection.StringList;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.constants.ResourceStatus;
import com.filenet.api.core.Domain;
import com.filenet.api.core.Factory;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.property.FilterElement;
import com.filenet.api.property.Properties;
import com.filenet.api.property.PropertyFilter;
import com.filenet.api.query.SearchSQL;
import com.filenet.api.query.SearchScope;
import com.filenet.api.sweep.CmQueueSweep;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.json.CoreJson;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Automates the official IBM FileNet P8 5.7 native OpenSearch / Elasticsearch CBR configuration
 * inside Content Platform Engine via {@code Jace.jar} (matching IBM whitepaper steps 1–4):
 * <ol>
 *   <li>Domain-level {@link CmElasticSearchCluster}</li>
 *   <li>ObjectStore-level {@link CmElasticSearchIndexArea} (shards &amp; replicas)</li>
 *   <li>ObjectStore {@code TextSearchEnabled=true} &amp; {@code ElasticSearchAnalyzers} ({@code dutch, english, simple})</li>
 *   <li>Class &amp; String Property {@code IsCBREnabled=true} ({@code Document}, optional {@code Folder}) + initial {@link IndexJob}</li>
 * </ol>
 */
public class FileNetCbrOpenSearchSetup {

    private static final Logger LOG = LoggerFactory.getLogger(FileNetCbrOpenSearchSetup.class);

    private final FNClient fnClient;
    private final GatewayConfig config;

    public FileNetCbrOpenSearchSetup(FNClient fnClient, GatewayConfig config) {
        this.fnClient = fnClient;
        this.config = config;
    }

    public record CbrSetupRequest(
            String clusterDisplayName,
            List<String> clusterNodes,
            String principal,
            String credential,
            boolean sslEnabled,
            boolean validateServerCertificate,
            boolean validateCertificateHost,
            String indexAreaName,
            int shards,
            int replicas,
            List<String> analyzers,
            boolean enableDocumentClass,
            boolean enableFolderClass,
            boolean submitInitialIndexJob
    ) {
    }

    public ObjectNode inspectStatus(GatewayPrincipal principal) {
        return fnClient.execute(principal, os -> {
            Domain domain = Factory.Domain.fetchInstance(os.getConnection(), null, null);
            domain.refresh(new String[]{"ElasticSearchClusters"});
            os.refresh(new String[]{
                    "IndexAreas", "QueueSweeps", "TextSearchEnabled", "ElasticSearchAnalyzers", "DisplayName"
            });

            ArrayNode clusters = CoreJson.arrayNode();
            CmElasticSearchClusterSet clusterSet = domain.get_ElasticSearchClusters();
            if (clusterSet != null) {
                Iterator<?> it = clusterSet.iterator();
                while (it.hasNext()) {
                    if (it.next() instanceof CmElasticSearchCluster c) {
                        c.refresh(new String[]{
                                "Id", "DisplayName", "ClusterNodeNames", "ElasticSearchPrincipal",
                                "IsSSLEnabled", "ValidateServerCertificate", "ValidateCertificateHost",
                                "SupportedAnalyzers"
                        });
                        ArrayNode nodes = CoreJson.arrayNode();
                        StringList nodeNames = c.get_ClusterNodeNames();
                        if (nodeNames != null) {
                            for (Object n : nodeNames) {
                                nodes.add(String.valueOf(n));
                            }
                        }
                        ArrayNode supported = CoreJson.arrayNode();
                        StringList supportedList = c.get_SupportedAnalyzers();
                        if (supportedList != null) {
                            for (Object sa : supportedList) {
                                supported.add(String.valueOf(sa));
                            }
                        }
                        ObjectNode clusterNode = CoreJson.objectNode()
                                .put("id", c.get_Id() == null ? "" : c.get_Id().toString())
                                .put("displayName", c.get_DisplayName())
                                .put("principal", c.get_ElasticSearchPrincipal())
                                .put("sslEnabled", Boolean.TRUE.equals(c.get_IsSSLEnabled()))
                                .put("validateServerCertificate", Boolean.TRUE.equals(c.get_ValidateServerCertificate()))
                                .put("validateCertificateHost", Boolean.TRUE.equals(c.get_ValidateCertificateHost()));
                        clusterNode.set("clusterNodes", nodes);
                        clusterNode.set("supportedAnalyzers", supported);
                        clusters.add(clusterNode);
                    }
                }
            }

            PropertyFilter iaFilter = new PropertyFilter();
            iaFilter.setMaxRecursion(2);
            iaFilter.addIncludeProperty(new FilterElement(0, null, Boolean.TRUE,
                    "Id DisplayName ResourceStatus IndexShards IndexReplicas MaximumResultsWindow ElasticSearchIndexes",
                    null));
            iaFilter.addIncludeProperty(new FilterElement(1, null, Boolean.TRUE,
                    "IndexName IndexedObjectCount IndexSizeKbytes IndexingStatus ResourceStatus UpdateFailureDescription",
                    null));

            ArrayNode indexAreas = CoreJson.arrayNode();
            IndexAreaSet areaSet = os.get_IndexAreas();
            if (areaSet != null) {
                Iterator<?> it = areaSet.iterator();
                while (it.hasNext()) {
                    if (it.next() instanceof CmElasticSearchIndexArea ia) {
                        ia.refresh(iaFilter);
                        ArrayNode indexes = CoreJson.arrayNode();
                        CmElasticSearchIndexList idxList = ia.get_ElasticSearchIndexes();
                        if (idxList != null) {
                            for (Object obj : idxList) {
                                if (obj instanceof CmElasticSearchIndex idx) {
                                    Properties p = idx.getProperties();
                                    ObjectNode idxObj = CoreJson.objectNode()
                                            .put("indexName", safeString(p, "IndexName"))
                                            .put("indexingStatus", safeString(p, "IndexingStatus"))
                                            .put("resourceStatus", safeString(p, "ResourceStatus"))
                                            .put("updateFailureDescription", safeString(p, "UpdateFailureDescription"));
                                    putProp(idxObj, "objectCount", safeProp(p, "IndexedObjectCount"));
                                    putProp(idxObj, "sizeKbytes", safeProp(p, "IndexSizeKbytes"));
                                    indexes.add(idxObj);
                                }
                            }
                        }
                        Properties iaProps = ia.getProperties();
                        ObjectNode iaObj = CoreJson.objectNode()
                                .put("id", ia.get_Id() == null ? "" : ia.get_Id().toString())
                                .put("displayName", safeString(iaProps, "DisplayName"))
                                .put("resourceStatus", safeString(iaProps, "ResourceStatus"));
                        putProp(iaObj, "shards", safeProp(iaProps, "IndexShards"));
                        putProp(iaObj, "replicas", safeProp(iaProps, "IndexReplicas"));
                        putProp(iaObj, "maximumResultsWindow", safeProp(iaProps, "MaximumResultsWindow"));
                        iaObj.set("indexes", indexes);
                        indexAreas.add(iaObj);
                    }
                }
            }

            ArrayNode queueSweeps = CoreJson.arrayNode();
            try {
                CmQueueSweepSet sweeps = os.get_QueueSweeps();
                if (sweeps != null) {
                    Iterator<?> sit = sweeps.iterator();
                    while (sit.hasNext()) {
                        if (sit.next() instanceof CmQueueSweep sw) {
                            sw.refresh(new String[]{
                                    "DisplayName", "IsEnabled", "ExaminedObjectCount",
                                    "ProcessedObjectCount", "FailedObjectCount",
                                    "MaxSweepWorkers", "SweepBatchSize"
                            });
                            Properties sp = sw.getProperties();
                            ObjectNode swObj = CoreJson.objectNode()
                                    .put("displayName", safeString(sp, "DisplayName"));
                            putProp(swObj, "isEnabled", safeProp(sp, "IsEnabled"));
                            putProp(swObj, "examinedObjectCount", safeProp(sp, "ExaminedObjectCount"));
                            putProp(swObj, "processedObjectCount", safeProp(sp, "ProcessedObjectCount"));
                            putProp(swObj, "failedObjectCount", safeProp(sp, "FailedObjectCount"));
                            putProp(swObj, "maxSweepWorkers", safeProp(sp, "MaxSweepWorkers"));
                            putProp(swObj, "sweepBatchSize", safeProp(sp, "SweepBatchSize"));
                            queueSweeps.add(swObj);
                        }
                    }
                }
            } catch (Exception e) {
                queueSweeps.add(CoreJson.objectNode().put("error", e.getMessage()));
            }

            ArrayNode indexJobs = CoreJson.arrayNode();
            try {
                SearchScope scope = new SearchScope(os);
                SearchSQL sql = new SearchSQL(
                        "SELECT TOP 10 Id, DateCreated, DescriptiveText, JobStatus, SubmittedCount, "
                                + "TimeLastProcessed, TimeAllSubmitted, LastFailureReason "
                                + "FROM IndexJob ORDER BY DateCreated DESC");
                IndependentObjectSet jobSet = scope.fetchObjects(sql, 10, null, Boolean.FALSE);
                if (jobSet != null) {
                    Iterator<?> jit = jobSet.iterator();
                    while (jit.hasNext()) {
                        if (jit.next() instanceof IndexJob job) {
                            Properties jp = job.getProperties();
                            ObjectNode jobObj = CoreJson.objectNode()
                                    .put("id", safeString(jp, "Id"))
                                    .put("dateCreated", safeString(jp, "DateCreated"))
                                    .put("descriptiveText", safeString(jp, "DescriptiveText"))
                                    .put("jobStatus", safeString(jp, "JobStatus"))
                                    .put("timeLastProcessed", safeString(jp, "TimeLastProcessed"))
                                    .put("timeAllSubmitted", safeString(jp, "TimeAllSubmitted"))
                                    .put("lastFailureReason", safeString(jp, "LastFailureReason"));
                            putProp(jobObj, "submittedCount", safeProp(jp, "SubmittedCount"));
                            indexJobs.add(jobObj);
                        }
                    }
                }
            } catch (Exception e) {
                indexJobs.add(CoreJson.objectNode().put("error", e.getMessage()));
            }

            ArrayNode analyzers = CoreJson.arrayNode();
            StringList aList = os.get_ElasticSearchAnalyzers();
            if (aList != null) {
                for (Object a : aList) {
                    analyzers.add(String.valueOf(a));
                }
            }

            ClassDefinition docClass = Factory.ClassDefinition.fetchInstance(os, "Document", null);
            ClassDefinition folderClass = Factory.ClassDefinition.fetchInstance(os, "Folder", null);

            ObjectNode status = CoreJson.objectNode()
                    .put("objectStore", os.get_DisplayName())
                    .put("textSearchEnabled", Boolean.TRUE.equals(os.get_TextSearchEnabled()))
                    .put("documentClassCbrEnabled", Boolean.TRUE.equals(docClass.get_IsCBREnabled()))
                    .put("folderClassCbrEnabled", Boolean.TRUE.equals(folderClass.get_IsCBREnabled()))
                    .put("gatewayCbrSearchEnabled", config != null && config.filenet().cbrEnabled());
            status.set("analyzers", analyzers);
            status.set("clusters", clusters);
            status.set("indexAreas", indexAreas);
            status.set("queueSweeps", queueSweeps);
            status.set("indexJobs", indexJobs);
            return status;
        });
    }

    @SuppressWarnings("unchecked")
    public ObjectNode configureOpenSearchCbr(GatewayPrincipal principal, CbrSetupRequest req) {
        fnClient.requireWritable();
        String tier = fnClient.environmentConfig().tier();
        boolean isProd = RuntimeMode.current().isProduction()
                || "prod".equalsIgnoreCase(tier)
                || "production".equalsIgnoreCase(tier);
        if (isProd && (!req.sslEnabled() || !req.validateServerCertificate() || !req.validateCertificateHost())) {
            throw new IllegalStateException(
                    "Refusing to disable OpenSearch TLS or certificate verification in production"
            );
        }
        String effectivePrincipal = (req.principal() == null || req.principal().isBlank())
                ? "admin"
                : req.principal().trim();
        String effectiveCredential = (req.credential() == null || req.credential().isBlank())
                ? resolveOpenSearchPassword(isProd)
                : req.credential();

        return fnClient.execute(principal, os -> {
            Domain domain = Factory.Domain.fetchInstance(os.getConnection(), null, null);
            domain.refresh(new String[]{"ElasticSearchClusters", "DefaultSite", "Sites"});
            ArrayNode actions = CoreJson.arrayNode();

            Site site = domain.get_DefaultSite();
            if (site == null && domain.get_Sites() != null) {
                Iterator<?> sit = domain.get_Sites().iterator();
                if (sit.hasNext() && sit.next() instanceof Site s) {
                    site = s;
                }
            }
            if (site == null) {
                throw new IllegalStateException("No FileNet Domain Site found to assign to CmElasticSearchIndexArea");
            }

            // 1. Domain-level CmElasticSearchCluster (only 1 allowed per FileNet Domain!)
            CmElasticSearchCluster cluster = null;
            CmElasticSearchClusterSet existingClusters = domain.get_ElasticSearchClusters();
            if (existingClusters != null) {
                Iterator<?> it = existingClusters.iterator();
                if (it.hasNext() && it.next() instanceof CmElasticSearchCluster existing) {
                    cluster = existing;
                    cluster.refresh(new String[]{
                            "DisplayName", "ClusterNodeNames", "ElasticSearchPrincipal",
                            "IsSSLEnabled", "ValidateServerCertificate", "ValidateCertificateHost"
                    });
                }
            }
            boolean createdCluster = (cluster == null);
            if (createdCluster) {
                cluster = Factory.CmElasticSearchCluster.createInstance(domain, null);
            }
            cluster.set_DisplayName(
                    req.clusterDisplayName() == null || req.clusterDisplayName().isBlank()
                            ? "OpenSearch-Cluster"
                            : req.clusterDisplayName().trim()
            );
            StringList nodeList = Factory.StringList.createList();
            if (req.clusterNodes() != null) {
                for (String node : req.clusterNodes()) {
                    if (node != null && !node.isBlank()) {
                        nodeList.add(node.trim());
                    }
                }
            }
            if (nodeList.isEmpty()) {
                throw new IllegalArgumentException("At least one clusterNode (host:port) is required");
            }
            cluster.set_ClusterNodeNames(nodeList);
            cluster.set_ElasticSearchPrincipal(effectivePrincipal);
            cluster.set_ElasticSearchCredential(effectiveCredential.getBytes(StandardCharsets.UTF_8));
            cluster.set_IsSSLEnabled(req.sslEnabled());
            cluster.set_ValidateServerCertificate(req.validateServerCertificate());
            cluster.set_ValidateCertificateHost(req.validateCertificateHost());
            cluster.save(RefreshMode.REFRESH);
            actions.add((createdCluster ? "Created" : "Updated") + " Domain CmElasticSearchCluster '"
                    + cluster.get_DisplayName() + "' -> " + req.clusterNodes());

            // 2. ObjectStore-level CmElasticSearchIndexArea (only 1 per ObjectStore)
            os.refresh(new String[]{"DisplayName", "IndexAreas", "TextSearchEnabled", "ElasticSearchAnalyzers"});
            CmElasticSearchIndexArea indexArea = null;
            IndexAreaSet existingAreas = os.get_IndexAreas();
            if (existingAreas != null) {
                Iterator<?> it = existingAreas.iterator();
                while (it.hasNext()) {
                    if (it.next() instanceof CmElasticSearchIndexArea existingIa) {
                        existingIa.refresh(new String[]{"DisplayName"});
                        indexArea = existingIa;
                        break;
                    }
                }
            }
            if (indexArea == null) {
                indexArea = Factory.CmElasticSearchIndexArea.createInstance(os);
                indexArea.set_DisplayName(
                        req.indexAreaName() == null || req.indexAreaName().isBlank()
                                ? "ES_IA"
                                : req.indexAreaName().trim()
                );
                indexArea.set_DescriptiveText("OpenSearch CBR index area configured by ECM Gateway");
                indexArea.set_Site(site);
                indexArea.set_ResourceStatus(ResourceStatus.OPEN);
                indexArea.set_IndexShards(Math.max(1, req.shards()));
                indexArea.set_IndexReplicas(Math.max(0, req.replicas()));
                indexArea.set_MaximumResultsWindow(10_000);
                indexArea.set_CmStandbyActivationPriority(0);
                indexArea.save(RefreshMode.REFRESH);
                actions.add("Created ObjectStore CmElasticSearchIndexArea '" + indexArea.get_DisplayName()
                        + "' (shards=" + Math.max(1, req.shards()) + ", replicas=" + Math.max(0, req.replicas())
                        + ", maxResultsWindow=10000)");
            } else {
                actions.add("Reused existing CmElasticSearchIndexArea '" + indexArea.get_DisplayName() + "'");
            }

            // 3. ObjectStore Analyzers (dutch, english, simple) & TextSearchEnabled = true
            List<String> targetAnalyzers = (req.analyzers() == null || req.analyzers().isEmpty())
                    ? List.of("dutch", "english", "simple")
                    : req.analyzers();
            StringList analyzerList = Factory.StringList.createList();
            for (String a : targetAnalyzers) {
                if (a != null && !a.isBlank()) {
                    analyzerList.add(a.trim());
                }
            }
            os.set_ElasticSearchAnalyzers(analyzerList);
            os.set_TextSearchEnabled(Boolean.TRUE);
            os.save(RefreshMode.REFRESH);
            actions.add("Enabled TextSearch on ObjectStore with analyzers=" + targetAnalyzers);

            // 4. Enable CBR on Document (and optionally Folder) classes + title/name string properties
            if (req.enableDocumentClass()) {
                enableClassCbr(os, "Document", List.of("DocumentTitle"), actions);
            }
            if (req.enableFolderClass()) {
                enableClassCbr(os, "Folder", List.of("FolderName"), actions);
            }

            // 5. Optionally submit initial IndexJob for existing Document objects
            String indexJobId = null;
            if (req.submitInitialIndexJob() && req.enableDocumentClass()) {
                IndexJob job = Factory.IndexJob.createInstance(os);
                job.set_DescriptiveText("Initial OpenSearch CBR index job triggered by ECM Gateway");
                IndexJobClassItem item = Factory.IndexJobClassItem.createInstance(os);
                ClassDefinition docDef = Factory.ClassDefinition.fetchInstance(os, "Document", null);
                item.set_ClassDefinition(docDef);
                item.set_IncludeSubclassesRequested(Boolean.TRUE);
                IndexJobItemList items = Factory.IndexJobItem.createList();
                items.add(item);
                job.set_IndexItems(items);
                job.save(RefreshMode.REFRESH);
                indexJobId = job.get_Id() == null ? "submitted" : job.get_Id().toString();
                actions.add("Submitted IndexJob for Document (incl. subclasses): " + indexJobId);
            }

            LOG.info("Configured FileNet P8 native OpenSearch CBR on {}: {}", os.get_DisplayName(), CoreJson.encode(actions));
            ObjectNode out = CoreJson.objectNode()
                    .put("ok", true)
                    .put("indexJobId", indexJobId);
            out.set("actions", actions);
            return out;
        });
    }

    private static void enableClassCbr(ObjectStore os, String className, List<String> stringProps, ArrayNode actions) {
        ClassDefinition classDef = Factory.ClassDefinition.fetchInstance(os, className, null);
        boolean dirty = false;
        if (!Boolean.TRUE.equals(classDef.get_IsCBREnabled())) {
            classDef.set_IsCBREnabled(Boolean.TRUE);
            dirty = true;
        }
        PropertyDefinitionList propDefs = classDef.get_PropertyDefinitions();
        if (propDefs != null && stringProps != null) {
            for (Object obj : propDefs) {
                if (obj instanceof PropertyDefinitionString pds) {
                    String sym = pds.get_SymbolicName();
                    if (sym != null && stringProps.stream().anyMatch(s -> s.equalsIgnoreCase(sym))
                            && !Boolean.TRUE.equals(pds.get_IsCBREnabled())) {
                        pds.set_IsCBREnabled(Boolean.TRUE);
                        dirty = true;
                    }
                } else if (obj instanceof PropertyDefinition) {
                    // non-string property
                }
            }
        }
        if (dirty) {
            classDef.save(RefreshMode.REFRESH);
            actions.add("Enabled CBR on class '" + className + "' (and properties " + stringProps + ")");
        } else {
            actions.add("CBR already enabled on class '" + className + "'");
        }
    }

    private static void putProp(ObjectNode target, String key, Object val) {
        if (val == null) {
            target.putNull(key);
        } else if (val instanceof Boolean b) {
            target.put(key, b);
        } else if (val instanceof Integer i) {
            target.put(key, i);
        } else if (val instanceof Long l) {
            target.put(key, l);
        } else if (val instanceof Double d) {
            target.put(key, d);
        } else if (val instanceof Number n) {
            target.put(key, n.doubleValue());
        } else {
            target.put(key, String.valueOf(val));
        }
    }

    private static Object safeProp(Properties props, String name) {
        if (props == null || !props.isPropertyPresent(name)) {
            return null;
        }
        Object val = props.getObjectValue(name);
        if (val == null || val instanceof String || val instanceof Number || val instanceof Boolean) {
            return val;
        }
        return String.valueOf(val);
    }

    private static String safeString(Properties props, String name) {
        Object val = safeProp(props, name);
        return val == null ? null : String.valueOf(val);
    }

    private String resolveOpenSearchPassword(boolean isProd) {
        String fromEnv = System.getenv("OPENSEARCH_ADMIN_PASSWORD");
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv.trim();
        }
        if (isProd) {
            throw new IllegalStateException(
                    "OpenSearch credential must be provided in the request or via OPENSEARCH_ADMIN_PASSWORD in production"
            );
        }
        for (Path candidate : List.of(Path.of(".env.opensearch"), Path.of("..", ".env.opensearch"))) {
            if (Files.isRegularFile(candidate)) {
                try {
                    for (String line : Files.readAllLines(candidate, StandardCharsets.UTF_8)) {
                        if (line.startsWith("OPENSEARCH_ADMIN_PASSWORD=")) {
                            return line.substring("OPENSEARCH_ADMIN_PASSWORD=".length()).trim();
                        }
                    }
                } catch (Exception ignored) {
                }
            }
        }
        throw new IllegalStateException("OpenSearch credential not configured (provide credential or set OPENSEARCH_ADMIN_PASSWORD)");
    }
}
