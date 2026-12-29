package nl.ecm.gateway.core.json;

import java.util.Collection;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

/**
 * Framework-agnostic Jackson JSON utility for {@code ecm-gateway-core}.
 *
 * <p>Replaces Vert.x {@code JsonObject}/{@code JsonArray} inside the core module so
 * {@code ecm-gateway-core} compiles and runs cleanly in Quarkus, Spring Boot, and standalone CLI
 * runtimes with zero Vert.x or framework dependencies.
 */
public final class CoreJson {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final ObjectMapper PRETTY_MAPPER = new ObjectMapper()
            .enable(SerializationFeature.INDENT_OUTPUT);

    private CoreJson() {
    }

    public static ObjectMapper mapper() {
        return MAPPER;
    }

    public static ObjectNode objectNode() {
        return MAPPER.createObjectNode();
    }

    public static ArrayNode arrayNode() {
        return MAPPER.createArrayNode();
    }

    public static ArrayNode stringArray(Collection<String> values) {
        ArrayNode arr = MAPPER.createArrayNode();
        if (values != null) {
            for (String v : values) {
                arr.add(v);
            }
        }
        return arr;
    }

    public static ObjectNode parseObject(String json) {
        if (json == null || json.isBlank()) {
            return MAPPER.createObjectNode();
        }
        try {
            JsonNode parsed = MAPPER.readTree(json);
            if (parsed instanceof ObjectNode obj) {
                return obj;
            }
            throw new IllegalArgumentException("Expected JSON object");
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Invalid JSON object: " + e.getOriginalMessage(), e);
        }
    }

    public static ArrayNode parseArray(String json) {
        if (json == null || json.isBlank()) {
            return MAPPER.createArrayNode();
        }
        try {
            JsonNode parsed = MAPPER.readTree(json);
            if (parsed instanceof ArrayNode arr) {
                return arr;
            }
            throw new IllegalArgumentException("Expected JSON array");
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("Invalid JSON array: " + e.getOriginalMessage(), e);
        }
    }

    public static String encode(JsonNode node) {
        if (node == null) {
            return "null";
        }
        try {
            return MAPPER.writeValueAsString(node);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed encoding JSON: " + e.getMessage(), e);
        }
    }

    public static String encodePrettily(JsonNode node) {
        if (node == null) {
            return "null";
        }
        try {
            return PRETTY_MAPPER.writeValueAsString(node);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed encoding pretty JSON: " + e.getMessage(), e);
        }
    }

    public static ObjectNode copy(ObjectNode source) {
        return source == null ? MAPPER.createObjectNode() : source.deepCopy();
    }

    public static String getString(ObjectNode obj, String field) {
        return getString(obj, field, null);
    }

    public static String getString(ObjectNode obj, String field, String defaultValue) {
        if (obj == null) {
            return defaultValue;
        }
        JsonNode node = obj.get(field);
        if (node == null || node.isNull()) {
            return defaultValue;
        }
        return node.asText();
    }

    public static boolean getBoolean(ObjectNode obj, String field, boolean defaultValue) {
        if (obj == null) {
            return defaultValue;
        }
        JsonNode node = obj.get(field);
        if (node == null || node.isNull()) {
            return defaultValue;
        }
        return node.asBoolean(defaultValue);
    }

    public static int getInt(ObjectNode obj, String field, int defaultValue) {
        if (obj == null) {
            return defaultValue;
        }
        JsonNode node = obj.get(field);
        if (node == null || node.isNull()) {
            return defaultValue;
        }
        return node.asInt(defaultValue);
    }

    public static Integer getInteger(ObjectNode obj, String field) {
        if (obj == null) {
            return null;
        }
        JsonNode node = obj.get(field);
        if (node == null || node.isNull()) {
            return null;
        }
        return node.asInt();
    }

    public static long getLong(ObjectNode obj, String field, long defaultValue) {
        if (obj == null) {
            return defaultValue;
        }
        JsonNode node = obj.get(field);
        if (node == null || node.isNull()) {
            return defaultValue;
        }
        return node.asLong(defaultValue);
    }

    public static ObjectNode getObject(ObjectNode obj, String field) {
        if (obj == null) {
            return null;
        }
        JsonNode node = obj.get(field);
        return node instanceof ObjectNode o ? o : null;
    }

    public static ObjectNode getObjectOrEmpty(ObjectNode obj, String field) {
        ObjectNode found = getObject(obj, field);
        return found != null ? found : MAPPER.createObjectNode();
    }

    public static ArrayNode getArray(ObjectNode obj, String field) {
        if (obj == null) {
            return null;
        }
        JsonNode node = obj.get(field);
        return node instanceof ArrayNode a ? a : null;
    }

    public static String getStringAt(ArrayNode arr, int index) {
        if (arr == null || index < 0 || index >= arr.size()) {
            return null;
        }
        JsonNode node = arr.get(index);
        return (node == null || node.isNull()) ? null : node.asText();
    }

    public static ObjectNode getObjectAt(ArrayNode arr, int index) {
        if (arr == null || index < 0 || index >= arr.size()) {
            return null;
        }
        JsonNode node = arr.get(index);
        return node instanceof ObjectNode o ? o : null;
    }
}
