package nl.ecm.gateway.protocol.http;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.json.CoreJson;

/**
 * Lightweight bridge between framework-agnostic Jackson {@link ObjectNode}/{@link ArrayNode}
 * returned by {@code ecm-gateway-core} and Vert.x {@link JsonObject}/{@link JsonArray} used by the
 * current Quarkus/Vert.x HTTP layer.
 *
 * <p>Removed completely when migrating the HTTP layer to Spring Boot (where Jackson nodes serialize
 * natively).
 */
public final class VertxJsonBridge {

    private VertxJsonBridge() {
    }

    public static JsonObject toVertx(ObjectNode node) {
        return node == null ? null : new JsonObject(CoreJson.encode(node));
    }

    public static JsonArray toVertx(ArrayNode node) {
        return node == null ? null : new JsonArray(CoreJson.encode(node));
    }

    public static ObjectNode toJackson(JsonObject obj) {
        return obj == null ? CoreJson.objectNode() : CoreJson.parseObject(obj.encode());
    }

    public static ArrayNode toJackson(JsonArray arr) {
        return arr == null ? CoreJson.arrayNode() : CoreJson.parseArray(arr.encode());
    }
}
