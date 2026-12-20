package nl.ecm.gateway.core.domain;

import java.util.List;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;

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

    public JsonObject toJson() {
        JsonArray arr = new JsonArray();
        for (SearchHit hit : hits) {
            arr.add(hit.toJson());
        }
        return new JsonObject()
                .put("query", query)
                .put("basePath", basePath)
                .put("engine", engine)
                .put("durationMs", durationMs)
                .put("scannedNodes", scannedNodes)
                .put("totalHits", hits.size())
                .put("truncated", truncated)
                .put("hits", arr);
    }
}
