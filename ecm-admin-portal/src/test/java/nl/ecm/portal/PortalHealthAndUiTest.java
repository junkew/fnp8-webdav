package nl.ecm.portal;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonObject;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the standalone {@code ecm-admin-portal} Quarkus application boots independently
 * (zero FileNet/core compile dependency), serves its health endpoint, and delivers the built
 * React/TypeScript Admin Cockpit SPA.
 */
@QuarkusTest
class PortalHealthAndUiTest {

    @TestHTTPResource("/")
    URI baseUri;

    private final HttpClient client = HttpClient.newHttpClient();

    @Test
    void healthEndpointAndBuiltReactSpaAreServed() throws Exception {
        HttpResponse<String> health = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/portal/health")).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(200, health.statusCode());
        JsonObject json = new JsonObject(health.body());
        assertEquals("UP", json.getString("status"));
        assertEquals("ecm-admin-portal", json.getString("service"));

        HttpResponse<String> index = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/index.html")).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(200, index.statusCode());
        assertTrue(index.body().contains("ECM Admin Portal"));
        assertTrue(index.body().contains("<div id=\"root\"></div>"));
        assertEquals("nosniff", index.headers().firstValue("X-Content-Type-Options").orElse(""));
        assertEquals("DENY", index.headers().firstValue("X-Frame-Options").orElse(""));
        assertEquals("no-referrer", index.headers().firstValue("Referrer-Policy").orElse(""));

        HttpResponse<byte[]> compressed = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/index.html"))
                        .header("Accept-Encoding", "gzip")
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, compressed.statusCode());
        assertEquals("gzip", compressed.headers().firstValue("Content-Encoding").orElse(""));

        HttpResponse<String> live = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/q/health/live")).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(200, live.statusCode());
        assertTrue(live.body().contains("\"UP\""));

        HttpResponse<String> ready = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/q/health/ready")).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(200, ready.statusCode());
        assertTrue(ready.body().contains("\"UP\""));
    }

    @Test
    void proxyUriCanonicalizationBlocksTraversalAndMatrixParameters() {
        assertEquals("/api/v1/roles?active=true",
                PortalGatewayProxy.validateAndCanonicalizeApiUri("/api/v1/roles?active=true"));
        assertEquals("/api/v1/nodes/children?path=%2FDocs",
                PortalGatewayProxy.validateAndCanonicalizeApiUri("/api/v1/nodes/children?path=%2FDocs"));

        assertThrows(IllegalArgumentException.class,
                () -> PortalGatewayProxy.validateAndCanonicalizeApiUri("/api/v1/%2e%2e/wopi/ui"));
        assertThrows(IllegalArgumentException.class,
                () -> PortalGatewayProxy.validateAndCanonicalizeApiUri("/api/v1/..;/secret"));
        assertThrows(IllegalArgumentException.class,
                () -> PortalGatewayProxy.validateAndCanonicalizeApiUri("/api/v1/roles#fragment"));
        assertThrows(IllegalArgumentException.class,
                () -> PortalGatewayProxy.validateAndCanonicalizeApiUri("/api/v1/roles\\evil"));
        assertThrows(IllegalArgumentException.class,
                () -> PortalGatewayProxy.validateAndCanonicalizeApiUri("/wopi/ui"));
    }

    @Test
    void proxyEnforcesMethodAllowlistCsrfAndTraversalRejectionOverHttp() throws Exception {
        // Disallowed HTTP method (PATCH) -> 405 Method Not Allowed
        HttpResponse<String> patch = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/api/v1/roles"))
                        .method("PATCH", HttpRequest.BodyPublishers.ofString("{}"))
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(405, patch.statusCode());

        // Cross-origin CSRF mutation -> 403 Forbidden
        HttpResponse<String> csrf = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/api/v1/roles/reset"))
                        .header("Origin", "https://evil.example")
                        .POST(HttpRequest.BodyPublishers.noBody())
                        .build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(403, csrf.statusCode());

        // Matrix-parameter traversal -> 400 Bad Request
        HttpResponse<String> traversal = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/api/v1/..;/secret")).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(400, traversal.statusCode());
    }
}
