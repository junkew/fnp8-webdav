package nl.ecm.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.RedirectUrlValidator;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.TransportSecurityFilter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end security verification covering Stored XSS, HTML/SVG download sandboxing, CSP/frame
 * headers, URL fragment restrictions, open-redirect blocks, cross-origin WebDAV Destination,
 * CSRF origin validation, rate limiting (429), auth-failure spike alerting, oversized XML DoS,
 * PROPFIND Depth: infinity, and X-Forwarded-Proto spoofing.
 */
@QuarkusTest
class SecurityHardeningTest {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository memoryRepo;

    @Inject
    RateLimitAndAbuseFilter rateLimitFilter;

    @Inject
    SecurityAlertEmitter alertEmitter;

    @Inject
    TransportSecurityFilter transportSecurityFilter;

    private final HttpClient client = HttpClient.newHttpClient();

    @BeforeEach
    void setup() {
        memoryRepo.reset();
        memoryRepo.setReadOnly(false);
        rateLimitFilter.resetForTest();
        alertEmitter.resetForTest();
        transportSecurityFilter.setRequireHttpsOverride(null);
        transportSecurityFilter.setTrustForwardedHeadersOverride(null);
    }

    @AfterEach
    void cleanup() {
        rateLimitFilter.resetForTest();
        alertEmitter.resetForTest();
        transportSecurityFilter.setRequireHttpsOverride(null);
        transportSecurityFilter.setTrustForwardedHeadersOverride(null);
    }

    @Test
    void xssIsEscapedInHtmlDirectoryAndUploadedSvgHtmlDownloadsAreSandboxed() throws Exception {
        // Seed raw backend directly with an XSS payload name (simulating legacy/FileNet node name)
        GatewayPrincipal admin = GatewayPrincipal.serviceAccount("admin");
        memoryRepo.createCollection(admin, DavPath.of("/<img src=x onerror=alert(1)>"));

        HttpResponse<String> dirHtml = send("GET", "/", null);
        assertEquals(200, dirHtml.statusCode());
        assertFalse(dirHtml.body().contains("<img src=x"));
        assertTrue(dirHtml.body().contains("&lt;img src=x onerror=alert(1)&gt;"));
        assertTrue(dirHtml.headers().firstValue("Content-Security-Policy").orElse("").contains("default-src 'none'"));
        assertEquals("DENY", dirHtml.headers().firstValue("X-Frame-Options").orElse(""));
        assertEquals("no-referrer", dirHtml.headers().firstValue("Referrer-Policy").orElse(""));

        // Upload active SVG file -> GET must force attachment + CSP sandbox
        assertEquals(201, send("PUT", "/xss.svg", "<svg onload='alert(1)'/>",
                "Content-Type", "image/svg+xml").statusCode());
        HttpResponse<String> svgGet = send("GET", "/xss.svg", null);
        assertEquals(200, svgGet.statusCode());
        assertTrue(svgGet.headers().firstValue("Content-Disposition").orElse("").startsWith("attachment;"));
        assertEquals("sandbox", svgGet.headers().firstValue("Content-Security-Policy").orElse(""));
    }

    @Test
    void urlFragmentsAndCrossOriginDestinationHeadersAreBlockedAndAlerted() throws Exception {
        assertThrows(DavException.class, () -> DavPath.fromEncodedUriPath("/docs/file.txt#frag"));
        assertThrows(DavException.class, () -> DavPath.fromEncodedUriPath("/docs/file%00.txt"));

        assertEquals(201, send("PUT", "/source.txt", "abc").statusCode());

        // Destination with URL fragment (#...) rejected + alerted
        HttpResponse<String> fragDest = send("MOVE", "/source.txt", null,
                "Destination", baseUri.resolve("/target.txt").toString() + "#section");
        assertEquals(400, fragDest.statusCode());
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.URL_FRAGMENT_REJECTED));

        // Cross-origin Destination host rejected + alerted
        HttpResponse<String> crossOriginDest = send("MOVE", "/source.txt", null,
                "Destination", "https://evil.example.com/stolen.txt");
        assertEquals(400, crossOriginDest.statusCode());
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.CROSS_ORIGIN_DESTINATION_BLOCKED));
    }

    @Test
    void openRedirectsAndFragmentedOidcUrisAreRejected() {
        // Trusted URLs succeed
        assertEquals("https://keycloak.corp.local/auth",
                RedirectUrlValidator.requireTrustedExternalUrl(
                        "https://keycloak.corp.local/auth", "https://keycloak.corp.local/realms/master", "test"));
        assertEquals("/wopi/ui",
                RedirectUrlValidator.requireSafeRedirect("/wopi/ui", "logout", "https://keycloak.corp.local"));

        // Open redirects, javascript:, protocol-relative //, and #fragments fail
        assertThrows(DavException.class, () -> RedirectUrlValidator.requireTrustedExternalUrl(
                "https://evil.example.com/auth", "https://keycloak.corp.local", "test"));
        assertThrows(DavException.class, () -> RedirectUrlValidator.requireTrustedExternalUrl(
                "https://keycloak.corp.local/auth#frag", "https://keycloak.corp.local", "test"));
        assertThrows(DavException.class, () -> RedirectUrlValidator.requireSafeRedirect(
                "//evil.example.com/phish", "logout", "https://keycloak.corp.local"));
        assertThrows(DavException.class, () -> RedirectUrlValidator.requireSafeRedirect(
                "javascript:alert(1)", "logout", "https://keycloak.corp.local"));
        assertThrows(DavException.class, () -> RedirectUrlValidator.validateOidcRedirectConfigUri(
                "https://gateway.corp.local/wopi/oidc/callback#frag", "wopi.oidc-redirect-uri"));
    }

    @Test
    void csrfOriginMismatchIsBlockedAndAlerted() throws Exception {
        assertEquals(201, send("MKCOL", "/docs", null).statusCode());

        HttpResponse<String> csrfRes = send("POST", "/wopi/folder/policy?user=elwin",
                new JsonObject().put("path", "/docs").put("allowFiles", false).encode(),
                "Content-Type", "application/json",
                "Origin", "https://evil-attacker.example.com");
        assertEquals(403, csrfRes.statusCode());
        assertTrue(csrfRes.body().contains("CSRF"));
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.CSRF_ORIGIN_MISMATCH));
    }

    @Test
    void rateLimitingReturns429AndAuthFailureSpikesEmitSecurityAlerts() throws Exception {
        // Test per-IP rate limiting on /wopi/folder/create (limit = 2/min)
        rateLimitFilter.setLimitOverridesForTest(100, 2);
        assertEquals(400, send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/").put("type", "file").put("name", "").encode(),
                "Content-Type", "application/json").statusCode());
        assertEquals(400, send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/").put("type", "file").put("name", "").encode(),
                "Content-Type", "application/json").statusCode());

        HttpResponse<String> throttled = send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/").put("type", "file").put("name", "a.txt").encode(),
                "Content-Type", "application/json");
        assertEquals(429, throttled.statusCode());
        assertTrue(throttled.headers().firstValue("Retry-After").isPresent());
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.RATE_LIMIT_EXCEEDED));

        // Test AUTH_FAILURE_SPIKE alert after 3 consecutive 403 responses
        rateLimitFilter.resetForTest();
        alertEmitter.resetForTest();
        alertEmitter.setAuthFailureThresholdOverride(3);
        for (int i = 0; i < 3; i++) {
            assertEquals(403, send("DELETE", "/_LEESMIJ_SLIMME_MAPPEN.txt", null).statusCode());
        }
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.AUTH_FAILURE_SPIKE
                        && a.severity() == SecurityAlertEmitter.Severity.HIGH));
    }

    @Test
    void propfindInfinityOversizedXmlAndSpoofedForwardedProtoAreBlocked() throws Exception {
        // PROPFIND Depth: infinity rejected with 403 propfind-finite-depth
        HttpResponse<String> inf = send("PROPFIND", "/", null, "Depth", "infinity");
        assertEquals(403, inf.statusCode());
        assertTrue(inf.body().contains("propfind-finite-depth"));
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.PROPFIND_LIMIT_EXCEEDED));

        // Oversized XML body (> 256 KB) rejected with 413 Payload Too Large
        String hugeXml = "<D:propfind xmlns:D=\"DAV:\">" + " ".repeat(270_000) + "</D:propfind>";
        HttpResponse<String> tooLarge = send("PROPFIND", "/", hugeXml, "Depth", "0");
        assertEquals(413, tooLarge.statusCode());
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.XML_BODY_TOO_LARGE));

        // Spoofed X-Forwarded-Proto: https rejected when trustForwardedHeaders=false
        transportSecurityFilter.setRequireHttpsOverride(true);
        transportSecurityFilter.setTrustForwardedHeadersOverride(false);
        HttpResponse<String> spoofed = send("OPTIONS", "/", null, "X-Forwarded-Proto", "https");
        assertEquals(426, spoofed.statusCode());
    }

    private HttpResponse<String> send(String method, String path, String body, String... headers) throws Exception {
        HttpRequest.BodyPublisher pub = body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8);
        HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri.resolve(path)).method(method, pub);
        for (int i = 0; i + 1 < headers.length; i += 2) {
            builder.header(headers[i], headers[i + 1]);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
}
