package nl.ecm.gateway.core.domain;

import java.time.Instant;
import java.util.Map;

import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.json.CoreJson;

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

    public ObjectNode toJson() {
        ObjectNode props = CoreJson.objectNode();
        if (customProperties != null) {
            customProperties.forEach(props::put);
        }
        ObjectNode obj = CoreJson.objectNode()
                .put("id", id)
                .put("path", path)
                .put("parentPath", parentPath)
                .put("name", name)
                .put("collection", collection)
                .put("contentType", contentType == null ? "" : contentType)
                .put("contentLength", contentLength)
                .put("versionLabel", versionLabel == null ? "" : versionLabel)
                .put("lastModifiedAt", lastModifiedAt == null ? "" : lastModifiedAt.toString())
                .put("matchedIn", matchedIn);
        obj.set("customProperties", props);
        return obj;
    }
}
