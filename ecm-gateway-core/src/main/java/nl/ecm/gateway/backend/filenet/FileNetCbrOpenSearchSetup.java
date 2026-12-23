package nl.ecm.gateway.backend.filenet;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Iterator;
import java.util.List;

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
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.RuntimeMode;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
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
@ApplicationScoped
public class FileNetCbrOpenSearchSetup {

    private static final Logger LOG = LoggerFactory.getLogger(FileNetCbrOpenSearchSetup.class);

    @Inject
    FNClient fnClient;

    @Inject
    GatewayConfig config;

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

    public JsonObject inspectStatus(GatewayPrincipal principal) {
        return fnClient.execute(principal, os -> {
            Domain domain = Factory.Domain.fetchInstance(os.getConnection(), null, null);
            domain.refresh(new String[]{"ElasticSearchClusters"});
            os.refresh(new String[]{
                    "IndexAreas", "QueueSweeps", "TextSearchEnabled", "ElasticSearchAnalyzers", "DisplayName"
            });

            JsonArray clusters = new JsonArray();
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
                        JsonArray nodes = new JsonArray();
                        StringList nodeNames = c.get_ClusterNodeNames();
                        if (nodeNames != null) {
                            for (Object n : nodeNames) {
                                nodes.add(String.valueOf(n));
                            }
                        }
                        JsonArray supported = new JsonArray();
                        StringList supportedList = c.get_SupportedAnalyzers();
                        if (supportedList != null) {
                            for (Object sa : supportedList) {
                                supported.add(String.valueOf(sa));
                            }
                        }
                        clusters.add(new JsonObject()
                                .put("id", c.get_Id() == null ? "" : c.get_Id().toString())
                                .put("displayName", c.get_DisplayName())
                                .put("clusterNodes", nodes)
                                .put("principal", c.get_ElasticSearchPrincipal())
                                .put("sslEnabled", Boolean.TRUE.equals(c.get_IsSSLEnabled()))
                                .put("validateServerCertificate", Boolean.TRUE.equals(c.get_ValidateServerCertificate()))
                                .put("validateCertificateHost", Boolean.TRUE.equals(c.get_ValidateCertificateHost()))
                                .put("supportedAnalyzers", supported));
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

            JsonArray indexAreas = new JsonArray();
            IndexAreaSet areaSet = os.get_IndexAreas();
            if (areaSet != null) {
                Iterator<?> it = areaSet.iterator();
                while (it.hasNext()) {
                    if (it.next() instanceof CmElasticSearchIndexArea ia) {
                        ia.refresh(iaFilter);
                        JsonArray indexes = new JsonArray();
                        CmElasticSearchIndexList idxList = ia.get_ElasticSearchIndexes();
                        if (idxList != null) {
                            for (Object obj : idxList) {
                                if (obj instanceof CmElasticSearchIndex idx) {
                                    Properties p = idx.getProperties();
                                    indexes.add(new JsonObject()
                                            .put("indexName", safeString(p, "IndexName"))
                                            .put("objectCount", safeProp(p, "IndexedObjectCount"))
                                            .put("sizeKbytes", safeProp(p, "IndexSizeKbytes"))
                                            .put("indexingStatus", safeString(p, "IndexingStatus"))
                                            .put("resourceStatus", safeString(p, "ResourceStatus"))
                                            .put("updateFailureDescription", safeString(p, "UpdateFailureDescription")));
                                }
                            }
                        }
                        Properties iaProps = ia.getProperties();
                        indexAreas.add(new JsonObject()
                                .put("id", ia.get_Id() == null ? "" : ia.get_Id().toString())
                                .put("displayName", safeString(iaProps, "DisplayName"))
                                .put("resourceStatus", safeString(iaProps, "ResourceStatus"))
                                .put("shards", safeProp(iaProps, "IndexShards"))
                                .put("replicas", safeProp(iaProps, "IndexReplicas"))
                                .put("maximumResultsWindow", safeProp(iaProps, "MaximumResultsWindow"))
                                .put("indexes", indexes));
                    }
                }
            }

            JsonArray queueSweeps = new JsonArray();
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
                            queueSweeps.add(new JsonObject()
                                    .put("displayName", safeString(sp, "DisplayName"))
                                    .put("isEnabled", safeProp(sp, "IsEnabled"))
                                    .put("examinedObjectCount", safeProp(sp, "ExaminedObjectCount"))
                                    .put("processedObjectCount", safeProp(sp, "ProcessedObjectCount"))
                                    .put("failedObjectCount", safeProp(sp, "FailedObjectCount"))
                                    .put("maxSweepWorkers", safeProp(sp, "MaxSweepWorkers"))
                                    .put("sweepBatchSize", safeProp(sp, "SweepBatchSize")));
                        }
                    }
                }
            } catch (Exception e) {
                queueSweeps.add(new JsonObject().put("error", e.getMessage()));
            }

            JsonArray indexJobs = new JsonArray();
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
                            indexJobs.add(new JsonObject()
                                    .put("id", safeString(jp, "Id"))
                                    .put("dateCreated", safeString(jp, "DateCreated"))
                                    .put("descriptiveText", safeString(jp, "DescriptiveText"))
                                    .put("jobStatus", safeString(jp, "JobStatus"))
                                    .put("submittedCount", safeProp(jp, "SubmittedCount"))
                                    .put("timeLastProcessed", safeString(jp, "TimeLastProcessed"))
                                    .put("timeAllSubmitted", safeString(jp, "TimeAllSubmitted"))
                                    .put("lastFailureReason", safeString(jp, "LastFailureReason")));
                        }
                    }
                }
            } catch (Exception e) {
                indexJobs.add(new JsonObject().put("error", e.getMessage()));
            }

            JsonArray analyzers = new JsonArray();
            StringList aList = os.get_ElasticSearchAnalyzers();
            if (aList != null) {
                for (Object a : aList) {
                    analyzers.add(String.valueOf(a));
                }
            }

            ClassDefinition docClass = Factory.ClassDefinition.fetchInstance(os, "Document", null);
            ClassDefinition folderClass = Factory.ClassDefinition.fetchInstance(os, "Folder", null);

            return new JsonObject()
                    .put("objectStore", os.get_DisplayName())
                    .put("textSearchEnabled", Boolean.TRUE.equals(os.get_TextSearchEnabled()))
                    .put("analyzers", analyzers)
                    .put("documentClassCbrEnabled", Boolean.TRUE.equals(docClass.get_IsCBREnabled()))
                    .put("folderClassCbrEnabled", Boolean.TRUE.equals(folderClass.get_IsCBREnabled()))
                    .put("gatewayCbrSearchEnabled", config != null && config.filenet().cbrEnabled())
                    .put("clusters", clusters)
                    .put("indexAreas", indexAreas)
                    .put("queueSweeps", queueSweeps)
                    .put("indexJobs", indexJobs);
        });
    }

    @SuppressWarnings("unchecked")
    public JsonObject configureOpenSearchCbr(GatewayPrincipal principal, CbrSetupRequest req) {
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
                ? (config != null && config.opensearch() != null ? config.opensearch().username() : "admin")
                : req.principal().trim();
        String effectiveCredential = (req.credential() == null || req.credential().isBlank())
                ? resolveOpenSearchPassword(isProd)
                : req.credential();

        return fnClient.execute(principal, os -> {
            Domain domain = Factory.Domain.fetchInstance(os.getConnection(), null, null);
            domain.refresh(new String[]{"ElasticSearchClusters", "DefaultSite", "Sites"});
            JsonArray actions = new JsonArray();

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

            LOG.info("Configured FileNet P8 native OpenSearch CBR on {}: {}", os.get_DisplayName(), actions.encode());
            return new JsonObject()
                    .put("ok", true)
                    .put("actions", actions)
                    .put("indexJobId", indexJobId);
        });
    }

    private static void enableClassCbr(ObjectStore os, String className, List<String> stringProps, JsonArray actions) {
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
        if (config != null && config.opensearch() != null && config.opensearch().password().isPresent()) {
            String configured = config.opensearch().password().get().trim();
            if (!configured.isEmpty()) {
                return configured;
            }
        }
        String fromEnv = System.getenv("OPENSEARCH_ADMIN_PASSWORD");
        if (fromEnv != null && !fromEnv.isBlank()) {
            return fromEnv.trim();
        }
        if (isProd) {
            throw new IllegalStateException(
                    "OpenSearch credential must be provided or configured via gateway.opensearch.password in production"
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
