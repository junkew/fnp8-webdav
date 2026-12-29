package nl.ecm.gateway.core.domain;

import java.util.List;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.json.CoreJson;

/**
 * Result envelope for server-side ECM search queries.
 */
public record SearchResult(
        String query,
        String basePath,
        String engine,
        long durationMs,
        int scannedNodes,
        boolean truncated,
        List<SearchHit> hits
) {

    public ObjectNode toJson() {
        ArrayNode arr = CoreJson.arrayNode();
        for (SearchHit hit : hits) {
            arr.add(hit.toJson());
        }
        ObjectNode obj = CoreJson.objectNode()
                .put("query", query)
                .put("basePath", basePath)
                .put("engine", engine)
                .put("durationMs", durationMs)
                .put("scannedNodes", scannedNodes)
                .put("totalHits", hits.size())
                .put("truncated", truncated);
        obj.set("hits", arr);
        return obj;
    }
}
