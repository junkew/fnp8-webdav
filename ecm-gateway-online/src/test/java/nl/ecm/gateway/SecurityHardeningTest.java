package nl.ecm.gateway;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.search.DocumentTextExtractor;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.core.visibility.WindowsDesktopIniPolicy;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.RedirectUrlValidator;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.TransportSecurityFilter;
import nl.ecm.gateway.security.oidc.JwksJwtVerifier;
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
    VirtualThreadExecutor virtualThreads;

    @Inject
    TransportSecurityFilter transportSecurityFilter;

    @Inject
    JwksJwtVerifier jwtVerifier;

    @Inject
    RepositoryRegistry repositoryRegistry;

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

    @Test
    void rangeAndRestDownloadsEnforceSandboxHeadersAndGzipCompressionWorks() throws Exception {
        String xssHtml = "<html><body><script>alert('xss')</script></body></html>";
        HttpResponse<String> put = send("PUT", "/attack.html", xssHtml, "Content-Type", "text/html");
        assertEquals(201, put.statusCode());

        // 206 Partial Content on active HTML must STILL enforce attachment + sandbox CSP
        HttpResponse<String> rangeRes = send("GET", "/attack.html", null, "Range", "bytes=0-19");
        assertEquals(206, rangeRes.statusCode());
        assertEquals("sandbox", rangeRes.headers().firstValue("Content-Security-Policy").orElse(""));
        assertTrue(rangeRes.headers().firstValue("Content-Disposition").orElse("").startsWith("attachment;"));

        // REST /api/v1/nodes/content download of active HTML must ALSO enforce attachment + sandbox CSP
        HttpResponse<String> restDl = send(
                "GET", "/api/v1/nodes/content?path=/attack.html", null,
                "X-Wopi-Dev-User", "elwin"
        );
        assertEquals(200, restDl.statusCode());
        assertEquals("sandbox", restDl.headers().firstValue("Content-Security-Policy").orElse(""));
        assertTrue(restDl.headers().firstValue("Content-Disposition").orElse("").startsWith("attachment;"));

        // gzip compression on OpenAPI JSON when Accept-Encoding: gzip is advertised
        HttpResponse<byte[]> gzipRes = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/api/v1/openapi.json"))
                        .header("Accept-Encoding", "gzip")
                        .GET()
                        .build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, gzipRes.statusCode());
        assertEquals("gzip", gzipRes.headers().firstValue("Content-Encoding").orElse(""));
    }

    @Test
    void kubernetesHealthProbesAndVirtualThreadBulkheadWork() throws Exception {
        HttpResponse<String> live = send("GET", "/q/health/live", null);
        assertEquals(200, live.statusCode());
        assertTrue(live.body().contains("\"UP\""));

        HttpResponse<String> ready = send("GET", "/q/health/ready", null);
        assertEquals(200, ready.statusCode());
        assertTrue(ready.body().contains("\"UP\""));
        assertTrue(ready.body().contains("ecmBackend"));
        assertTrue(ready.body().contains("lockBackend"));

        // Verify VirtualThreadExecutor bulkhead rejects when saturated and recovers immediately
        virtualThreads.configureBulkhead(1, 50, 15);
        try {
            CountDownLatch entered = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);
            CountDownLatch rejectedLatch = new CountDownLatch(1);
            AtomicBoolean rejected = new AtomicBoolean(false);

            virtualThreads.execute(() -> {
                entered.countDown();
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            });
            assertTrue(entered.await(2, TimeUnit.SECONDS));

            virtualThreads.execute(() -> {
            }, () -> {
                rejected.set(true);
                rejectedLatch.countDown();
            });
            assertTrue(rejectedLatch.await(2, TimeUnit.SECONDS));
            assertTrue(rejected.get());

            release.countDown();
        } finally {
            virtualThreads.configureBulkhead(128, 5000, 15);
        }
    }

    @Test
    void jwtVerifierRejectsMissingExpFutureNbfAndWrongAudience() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        jwtVerifier.clearKeys();
        jwtVerifier.registerStaticPublicKey("k-sec", kp.getPublic());
        try {
            long now = Instant.now().getEpochSecond();
            String valid = signRs256(kp, "k-sec", new JsonObject()
                    .put("sub", "alice")
                    .put("iss", "https://idp.example.com")
                    .put("aud", "ecm-gateway")
                    .put("exp", now + 300)
                    .put("nbf", now - 5));
            assertTrue(jwtVerifier.verify(valid, "https://idp.example.com", "ecm-gateway", () -> null, client).isPresent());

            // Missing exp MUST fail closed
            String noExp = signRs256(kp, "k-sec", new JsonObject()
                    .put("sub", "alice")
                    .put("iss", "https://idp.example.com")
                    .put("aud", "ecm-gateway"));
            assertTrue(jwtVerifier.verify(noExp, "https://idp.example.com", "ecm-gateway", () -> null, client).isEmpty());

            // Future nbf (>30s skew) MUST fail closed
            String futureNbf = signRs256(kp, "k-sec", new JsonObject()
                    .put("sub", "alice")
                    .put("iss", "https://idp.example.com")
                    .put("aud", "ecm-gateway")
                    .put("exp", now + 600)
                    .put("nbf", now + 300));
            assertTrue(jwtVerifier.verify(futureNbf, "https://idp.example.com", "ecm-gateway", () -> null, client).isEmpty());

            // Mismatched audience MUST fail closed
            String wrongAud = signRs256(kp, "k-sec", new JsonObject()
                    .put("sub", "alice")
                    .put("iss", "https://idp.example.com")
                    .put("aud", "other-client")
                    .put("exp", now + 300));
            assertTrue(jwtVerifier.verify(wrongAud, "https://idp.example.com", "ecm-gateway", () -> null, client).isEmpty());
        } finally {
            jwtVerifier.clearKeys();
        }
    }

    @Test
    void desktopIniBlocksUncIconsZipBombIsBoundedAndSafeSaveIsolatesUsersAndMime() throws Exception {
        // 1. WindowsDesktopIniPolicy rejects UNC iconResource & handles native FileNet ZaakNummer safely
        DavCollection evilFolder = new DavCollection(
                DavPath.of("/Zaak1"), "{1}", "Zaak1", Instant.now(), Instant.now(), "\"e\"",
                Map.of(
                        WindowsDesktopIniPolicy.PROP_ICON_RESOURCE, "\\\\attacker.evil\\share\\ntlm.ico,0",
                        new DavPropertyName("urn:filenet:p8:props", "ZaakNummer"), "Z-2026-42"
                )
        );
        String resolvedIcon = WindowsDesktopIniPolicy.resolveIconResource(evilFolder);
        assertFalse(resolvedIcon.contains("attacker.evil"));
        assertTrue(resolvedIcon.startsWith("%SystemRoot%\\System32\\"));
        assertTrue(WindowsDesktopIniPolicy.renderDesktopIniText(evilFolder).contains("Z-2026-42"));

        // 2. DavPath rejects control characters and malformed percent-encoding with HTTP 400
        DavException badPct = assertThrows(DavException.class, () -> DavPath.fromEncodedUriPath("/docs/%ZZ.txt"));
        assertEquals(400, badPct.statusCode());
        DavException ctrl = assertThrows(DavException.class, () -> DavPath.of("/docs/bad\r\nname.txt"));
        assertEquals(400, ctrl.statusCode());

        // 3. OOXML zip-bomb extraction is bounded without OOM
        ByteArrayOutputStream zipOut = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(zipOut)) {
            zos.putNextEntry(new ZipEntry("word/document.xml"));
            byte[] block = "<w:t>BOMBPAYLOAD </w:t>".repeat(500).getBytes(StandardCharsets.UTF_8);
            for (int i = 0; i < 400; i++) {
                zos.write(block);
            }
            zos.closeEntry();
        }
        String extracted = DocumentTextExtractor.extract(
                "bomb.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                new ByteArrayInputStream(zipOut.toByteArray()), 1024 * 1024L
        );
        assertFalse(extracted.isEmpty());
        assertTrue(extracted.length() <= 100_000);

        // 4. Safe-Save stores real DOCX MIME (not filename) & isolates staged temp files per user
        FilteringDavRepository filtered = repositoryRegistry.active();
        GatewayPrincipal alice = GatewayPrincipal.oidc("alice", "Alice", Set.of("fnp8-editor"), Set.of(), null);
        GatewayPrincipal bob = GatewayPrincipal.oidc("bob", "Bob", Set.of("fnp8-editor"), Set.of(), null);
        byte[] content = "hello-word".getBytes(StandardCharsets.UTF_8);
        filtered.putDocument(alice, DavPath.of("/5C9D8481.tmp"),
                new ByteArrayInputStream(content), content.length, "application/octet-stream", null);
        assertTrue(filtered.find(bob, DavPath.of("/5C9D8481.tmp")).isEmpty(),
                "Staged Office temp file must be isolated from other users");
        filtered.move(alice, DavPath.of("/5C9D8481.tmp"), DavPath.of("/memo.docx"), true);
        DavDocument committed = (DavDocument) filtered.find(alice, DavPath.of("/memo.docx")).orElseThrow();
        assertEquals("application/vnd.openxmlformats-officedocument.wordprocessingml.document", committed.contentType());

        // 5. HiddenPathVisibilityPolicy hides /CodeModules case-insensitively
        GatewayPrincipal admin = GatewayPrincipal.oidc("boss", "Boss", Set.of("admin"), Set.of(), null);
        memoryRepo.createCollection(admin, DavPath.of("/CodeModules"));
        assertTrue(filtered.find(alice, DavPath.of("/codemodules")).isEmpty());
    }

    private static String signRs256(KeyPair kp, String kid, JsonObject claims) throws Exception {
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                new JsonObject().put("alg", "RS256").put("typ", "JWT").put("kid", kid)
                        .encode().getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                claims.encode().getBytes(StandardCharsets.UTF_8));
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update((header + "." + payload).getBytes(StandardCharsets.US_ASCII));
        return header + "." + payload + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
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
