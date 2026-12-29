package nl.ecm.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import nl.ecm.gateway.security.oidc.OidcSessionStore;
import nl.ecm.gateway.security.oidc.WebDavTokenStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class WebDavPhantomTokenTest {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository repository;

    @Inject
    InMemoryLockManager lockManager;

    @Inject
    OidcSessionStore oidcSessionStore;

    @Inject
    WebDavTokenStore webDavTokenStore;

    @Inject
    KeycloakOidcClient oidcClient;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void resetState() {
        repository.reset();
        repository.setReadOnly(false);
        lockManager.clear();
        oidcSessionStore.clear();
        webDavTokenStore.clear();
    }

    @AfterEach
    void cleanup() {
        oidcSessionStore.clear();
        webDavTokenStore.clear();
    }

    @Test
    void issuesShortOpaqueWebDavTokenWorksWithBasicAndBearerAndRevokesCleanly() throws Exception {
        GatewayPrincipal jdoe = new GatewayPrincipal(
                "jdoe",
                "Jane Doe",
                Set.of("fnp8-editor", "fnp8-reader"),
                Set.of("CN=FN_Editors,OU=Groups,O=ISVD"),
                GatewayPrincipal.AuthType.KEYCLOAK_OIDC,
                null,
                "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJqZG9lIn0.fake-jwt-signature-for-test"
        );
        OidcSessionStore.OidcSession session = oidcSessionStore.putSession(
                jdoe,
                jdoe.bearerToken(),
                null,
                Instant.now().plusSeconds(3600),
                new JsonObject().put("preferred_username", "jdoe")
        );

        // 1. Issue short opaque Phantom Token via REST endpoint using OIDC session cookie
        HttpResponse<String> issuedRes = send(
                "GET",
                "/api/v1/auth/webdav-token",
                null,
                "Cookie", KeycloakOidcClient.SESSION_COOKIE + "=" + session.sessionId()
        );
        assertEquals(200, issuedRes.statusCode());
        JsonObject payload = new JsonObject(issuedRes.body());
        String opaqueToken = payload.getString("token");
        assertTrue(opaqueToken.startsWith(WebDavTokenStore.TOKEN_PREFIX), "Expected ecm_dav_ prefix");
        assertEquals(51, opaqueToken.length(), "256-bit base64url opaque token should be 51 chars (fits Windows Explorer)");
        assertEquals("opaque-webdav", payload.getString("tokenType"));
        assertEquals("jdoe", payload.getString("userId"));
        assertEquals(jdoe.bearerToken(), payload.getString("bearerToken"));
        assertTrue(payload.containsKey("expiresAt"));
        assertTrue(payload.getString("netUseCommand").contains("https://"));

        // 2. Owner binding enforced in WebDavTokenStore
        assertTrue(webDavTokenStore.resolve("jdoe", opaqueToken).isPresent());
        assertEquals(jdoe.bearerToken(), webDavTokenStore.resolve("jdoe", opaqueToken).orElseThrow().bearerToken());
        assertTrue(webDavTokenStore.resolve("other-user", opaqueToken).isEmpty());
        assertTrue(webDavTokenStore.resolve("jdoe", opaqueToken + "X").isEmpty());

        // 3. Windows Explorer Basic Auth (jdoe:ecm_dav_...) authenticates as jdoe on WebDAV & chunked upload
        String basicAuth = "Basic " + Base64.getEncoder().encodeToString(
                ("jdoe:" + opaqueToken).getBytes(StandardCharsets.UTF_8));
        String txPath = "/dav/uploads/jdoe/phantom-" + UUID.randomUUID();
        assertEquals(201, send("MKCOL", txPath, null, "Authorization", basicAuth).statusCode());
        assertEquals(201, send("PUT", txPath + "/00001", "Windows-Explorer-OK", "Authorization", basicAuth).statusCode());
        String dest = baseUri.resolve("/dav/files/jdoe/phantom-basic.txt").toString();
        assertEquals(201, send("MOVE", txPath + "/.file", null,
                "Authorization", basicAuth, "Destination", dest).statusCode());
        assertEquals("Windows-Explorer-OK",
                send("GET", "/phantom-basic.txt", null, "Authorization", basicAuth).body());

        // 4. Explicit Bearer ecm_dav_... also resolves jdoe cleanly
        String txPath2 = "/dav/uploads/jdoe/bearer-" + UUID.randomUUID();
        assertEquals(201, send("MKCOL", txPath2, null, "Authorization", "Bearer " + opaqueToken).statusCode());
        assertEquals(204, send("DELETE", txPath2, null, "Authorization", "Bearer " + opaqueToken).statusCode());

        // 5. Wrong Basic username with jdoe's token cannot act as jdoe (falls back in dev test mode -> 403 on jdoe's upload path)
        String wrongUserBasic = "Basic " + Base64.getEncoder().encodeToString(
                ("mallory:" + opaqueToken).getBytes(StandardCharsets.UTF_8));
        assertEquals(403, send("MKCOL", "/dav/uploads/jdoe/hijack-attempt", null,
                "Authorization", wrongUserBasic).statusCode());

        // 6. Explicit DELETE /api/v1/auth/webdav-token revokes token immediately
        HttpResponse<String> revokeRes = send(
                "DELETE",
                "/api/v1/auth/webdav-token",
                null,
                "Cookie", KeycloakOidcClient.SESSION_COOKIE + "=" + session.sessionId()
        );
        assertEquals(200, revokeRes.statusCode());
        assertEquals(1, new JsonObject(revokeRes.body()).getInteger("revoked"));
        assertTrue(webDavTokenStore.resolve("jdoe", opaqueToken).isEmpty());
        assertEquals(403, send("MKCOL", "/dav/uploads/jdoe/after-revoke", null,
                "Authorization", basicAuth).statusCode());
    }

    @Test
    void oidcLogoutImmediatelyRevokesSessionBoundWebDavTokens() {
        GatewayPrincipal alice = new GatewayPrincipal(
                "alice",
                "Alice",
                Set.of("fnp8-editor"),
                Set.of(),
                GatewayPrincipal.AuthType.KEYCLOAK_OIDC,
                null,
                "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig"
        );
        OidcSessionStore.OidcSession session = oidcSessionStore.putSession(
                alice, alice.bearerToken(), null, Instant.now().plusSeconds(1800), new JsonObject()
        );
        WebDavTokenStore.IssuedWebDavToken t1 = webDavTokenStore.issue(alice, session.sessionId(), null);
        WebDavTokenStore.IssuedWebDavToken standalone = webDavTokenStore.issue(alice, null, null);

        assertTrue(webDavTokenStore.resolve("alice", t1.rawToken()).isPresent());
        assertTrue(webDavTokenStore.resolve("alice", standalone.rawToken()).isPresent());

        // Logging out the OIDC session revokes the session-bound WebDAV token immediately
        oidcClient.logout(session.sessionId());
        assertFalse(webDavTokenStore.resolve("alice", t1.rawToken()).isPresent());
        assertTrue(webDavTokenStore.resolve("alice", standalone.rawToken()).isPresent());

        // User-wide revoke clears remaining standalone tokens too
        assertEquals(1, webDavTokenStore.revokeByUserId("alice"));
        assertFalse(webDavTokenStore.resolve("alice", standalone.rawToken()).isPresent());
    }

    @Test
    void streamsMultipleOneMegabyteChunksOverOpaqueTokenWithoutBackpressureDeadlock() throws Exception {
        GatewayPrincipal jdoe = new GatewayPrincipal(
                "jdoe",
                "Jane Doe",
                Set.of("fnp8-editor", "fnp8-reader"),
                Set.of(),
                GatewayPrincipal.AuthType.KEYCLOAK_OIDC,
                null,
                "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJqZG9lIn0.sig"
        );
        WebDavTokenStore.IssuedWebDavToken issued = webDavTokenStore.issue(jdoe, null, null);
        String authHeader = "Bearer " + issued.rawToken();

        int chunkCount = 12;
        int chunkSize = 1024 * 1024; // 1 MB each -> 12 MB total (triggers AsyncFile backpressure repeatedly)
        long totalBytes = (long) chunkCount * chunkSize;
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[][] chunks = new byte[chunkCount][];
        for (int i = 0; i < chunkCount; i++) {
            byte[] buf = new byte[chunkSize];
            byte fill = (byte) ('A' + i);
            java.util.Arrays.fill(buf, fill);
            chunks[i] = buf;
            sha.update(buf);
        }
        String expectedHash = "SHA256:" + HexFormat.of().formatHex(sha.digest());

        String txPath = "/dav/uploads/jdoe/stress-" + UUID.randomUUID();
        assertEquals(201, send("MKCOL", txPath, null,
                "Authorization", authHeader,
                "OC-Total-Length", String.valueOf(totalBytes),
                "OC-Checksum", expectedHash).statusCode());

        for (int i = 0; i < chunkCount; i++) {
            String chunkName = String.format("%05d", i + 1);
            HttpRequest req = HttpRequest.newBuilder(baseUri.resolve(txPath + "/" + chunkName))
                    .method("PUT", HttpRequest.BodyPublishers.ofByteArray(chunks[i]))
                    .header("Authorization", authHeader)
                    .build();
            HttpResponse<String> putRes = http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            assertEquals(201, putRes.statusCode(), "Failed on 1 MB chunk " + chunkName);
        }

        String dest = baseUri.resolve("/dav/files/jdoe/large-12mb.bin").toString();
        HttpResponse<String> commit = send("MOVE", txPath + "/.file", null,
                "Authorization", authHeader,
                "Destination", dest);
        assertEquals(201, commit.statusCode());
        assertEquals(String.valueOf(chunkCount), commit.headers().firstValue("X-ECM-Upload-Chunks").orElse(""));
        assertEquals(String.valueOf(totalBytes), commit.headers().firstValue("X-ECM-Upload-Bytes").orElse(""));
    }

    private HttpResponse<String> send(String method, String path, String body, String... headers) throws Exception {
        HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri.resolve(path));
        if (body == null) {
            builder.method(method, HttpRequest.BodyPublishers.noBody());
        } else {
            builder.method(method, HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        }
        for (int i = 0; i + 1 < headers.length; i += 2) {
            builder.header(headers[i], headers[i + 1]);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
}
