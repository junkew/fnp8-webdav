package nl.ecm.gateway.core.domain;

import java.time.Instant;
import java.util.Map;

import io.vertx.core.json.JsonObject;

/**
 * Single hit returned by the server-side ECM Search engine ({@code GET /api/v1/search}).
 */
public record SearchHit(
        String id,
        String path,
        String parentPath,
        String name,
        boolean collection,
        String contentType,
        long contentLength,
        String versionLabel,
        Instant lastModifiedAt,
        String matchedIn,
        Map<String, String> customProperties
) {

    public JsonObject toJson() {
        JsonObject props = new JsonObject();
        if (customProperties != null) {
            customProperties.forEach(props::put);
        }
        return new JsonObject()
                .put("id", id)
                .put("path", path)
                .put("parentPath", parentPath)
                .put("name", name)
                .put("collection", collection)
                .put("contentType", contentType == null ? "" : contentType)
                .put("contentLength", contentLength)
                .put("versionLabel", versionLabel == null ? "" : versionLabel)
                .put("lastModifiedAt", lastModifiedAt == null ? "" : lastModifiedAt.toString())
                .put("matchedIn", matchedIn)
                .put("customProperties", props);
    }
}
