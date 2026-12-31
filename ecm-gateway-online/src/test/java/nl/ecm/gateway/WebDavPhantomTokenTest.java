package nl.ecm.gateway;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpServer;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
import nl.ecm.gateway.security.oidc.JwksJwtVerifier;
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

    @Inject
    JwksJwtVerifier jwtVerifier;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void resetState() {
        repository.reset();
        repository.setReadOnly(false);
        lockManager.clear();
        oidcSessionStore.clear();
        webDavTokenStore.clear();
        oidcClient.setOidcTestOverrides(null, null, null);
        jwtVerifier.clearKeys();
    }

    @AfterEach
    void cleanup() {
        oidcSessionStore.clear();
        webDavTokenStore.clear();
        oidcClient.setOidcTestOverrides(null, null, null);
        jwtVerifier.clearKeys();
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

    @Test
    void streamsFiftyFiveMegabyteFileInFiveMegabyteChunksAndVerifiesSha256() throws Exception {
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
        String authHeader = "Basic " + Base64.getEncoder().encodeToString(
                ("jdoe:" + issued.rawToken()).getBytes(StandardCharsets.UTF_8));

        int chunkCount = 11;
        int chunkSize = 5 * 1024 * 1024; // 5 MiB per chunk -> 55 MiB total
        long totalBytes = (long) chunkCount * chunkSize;
        MessageDigest uploadSha = MessageDigest.getInstance("SHA-256");

        String txPath = "/dav/uploads/jdoe/chunk55-" + UUID.randomUUID();
        assertEquals(201, send("MKCOL", txPath, null,
                "Authorization", authHeader,
                "OC-Total-Length", String.valueOf(totalBytes)).statusCode());

        byte[] chunkBuf = new byte[chunkSize];
        for (int i = 0; i < chunkCount; i++) {
            fillDeterministicChunk(chunkBuf, i);
            uploadSha.update(chunkBuf);
            String chunkName = String.format("%05d", i + 1);
            HttpRequest putReq = HttpRequest.newBuilder(baseUri.resolve(txPath + "/" + chunkName))
                    .method("PUT", HttpRequest.BodyPublishers.ofByteArray(chunkBuf))
                    .header("Authorization", authHeader)
                    .build();
            HttpResponse<String> putRes = http.send(putReq, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            assertEquals(201, putRes.statusCode(), "Failed on 5 MiB chunk " + chunkName);
            assertEquals("chunk-upload", putRes.headers().firstValue("X-RateLimit-Tier").orElse(""));
        }
        String expectedShaHex = HexFormat.of().formatHex(uploadSha.digest());

        // Resume check: PROPFIND lists all 11 staged 5 MiB chunks
        HttpResponse<String> propfind = send("PROPFIND", txPath, null,
                "Authorization", authHeader,
                "Depth", "1");
        assertEquals(207, propfind.statusCode());
        assertTrue(propfind.body().contains(txPath + "/00001"));
        assertTrue(propfind.body().contains(txPath + "/00011"));

        // Assemble & commit with SHA-256 verification on MOVE /.file
        String dest = baseUri.resolve("/dav/files/jdoe/payload-55mb.bin").toString();
        HttpResponse<String> commit = send("MOVE", txPath + "/.file", null,
                "Authorization", authHeader,
                "Destination", dest,
                "OC-Checksum", "SHA256:" + expectedShaHex);
        assertEquals(201, commit.statusCode());
        assertEquals(String.valueOf(chunkCount), commit.headers().firstValue("X-ECM-Upload-Chunks").orElse(""));
        assertEquals(String.valueOf(totalBytes), commit.headers().firstValue("X-ECM-Upload-Bytes").orElse(""));
        assertEquals(404, send("PROPFIND", txPath, null, "Authorization", authHeader, "Depth", "1").statusCode());

        // Stream full 55 MiB download back and verify exact byte count and SHA-256 digest
        HttpRequest getReq = HttpRequest.newBuilder(baseUri.resolve("/payload-55mb.bin"))
                .GET()
                .header("Authorization", authHeader)
                .build();
        HttpResponse<InputStream> getRes = http.send(getReq, HttpResponse.BodyHandlers.ofInputStream());
        assertEquals(200, getRes.statusCode());
        MessageDigest downloadSha = MessageDigest.getInstance("SHA-256");
        long downloadedBytes = 0L;
        byte[] readBuf = new byte[64 * 1024];
        try (InputStream in = getRes.body()) {
            int n;
            while ((n = in.read(readBuf)) != -1) {
                downloadSha.update(readBuf, 0, n);
                downloadedBytes += n;
            }
        }
        assertEquals(totalBytes, downloadedBytes);
        assertEquals(expectedShaHex, HexFormat.of().formatHex(downloadSha.digest()));

        // Verify Range 206 Partial Content (first 1 MiB)
        HttpRequest rangeReq = HttpRequest.newBuilder(baseUri.resolve("/payload-55mb.bin"))
                .GET()
                .header("Authorization", authHeader)
                .header("Range", "bytes=0-1048575")
                .build();
        HttpResponse<byte[]> rangeRes = http.send(rangeReq, HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(206, rangeRes.statusCode());
        assertEquals(1024 * 1024, rangeRes.body().length);

        // Free 55 MiB payload immediately after test assertions
        repository.reset();
    }

    @Test
    void silentlyRefreshesShortLivedOidcAccessTokenSingleFlightAndTerminatesOnRevokedRefresh() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        jwtVerifier.registerStaticPublicKey("refresh-kid-1", kp.getPublic());

        AtomicInteger tokenCalls = new AtomicInteger(0);
        AtomicReference<String> nextResponseBody = new AtomicReference<>();
        AtomicInteger nextResponseStatus = new AtomicInteger(200);
        AtomicReference<String> lastFormBody = new AtomicReference<>();

        HttpServer mockIdp = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = mockIdp.getAddress().getPort();
        String issuer = "http://127.0.0.1:" + port + "/realms/master";
        String tokenEndpoint = issuer + "/protocol/openid-connect/token";
        String refreshedJwt = signTestJwt(kp, "refresh-kid-1", issuer, "fnp8-gateway", "jdoe", 300L);

        nextResponseBody.set(new JsonObject()
                .put("access_token", refreshedJwt)
                .put("expires_in", 300)
                .put("refresh_token", "rt-rotated-2")
                .put("refresh_expires_in", 1800)
                .encode());

        mockIdp.createContext("/realms/master/protocol/openid-connect/token", exchange -> {
            byte[] reqBytes = exchange.getRequestBody().readAllBytes();
            lastFormBody.set(new String(reqBytes, StandardCharsets.UTF_8));
            tokenCalls.incrementAndGet();
            byte[] respBytes = nextResponseBody.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(nextResponseStatus.get(), respBytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(respBytes);
            }
        });
        mockIdp.start();

        try {
            oidcClient.setOidcTestOverrides(
                    issuer,
                    "fnp8-gateway",
                    new KeycloakOidcClient.OidcDiscovery(
                            issuer,
                            issuer + "/protocol/openid-connect/auth",
                            tokenEndpoint,
                            issuer + "/protocol/openid-connect/certs",
                            issuer + "/protocol/openid-connect/logout"
                    )
            );

            // Seed a session whose 60s access_token just expired, while refresh_token is still valid for 30 min
            GatewayPrincipal stalePrincipal = GatewayPrincipal.oidc(
                    "jdoe", "Jane Doe", Set.of("fnp8-reader"), Set.of(), "stale-access-jwt"
            );
            OidcSessionStore.OidcSession seeded = oidcSessionStore.putSession(
                    stalePrincipal,
                    "stale-access-jwt",
                    "initial-id-token",
                    "rt-initial-1",
                    Instant.now().minusSeconds(5),
                    Instant.now().plusSeconds(1800),
                    new JsonObject().put("preferred_username", "jdoe")
            );

            // 1. Concurrent browser/portal calls must trigger ONLY ONE refresh_token call (single-flight!)
            ExecutorService pool = Executors.newFixedThreadPool(8);
            try {
                List<Callable<Optional<OidcSessionStore.OidcSession>>> tasks = new ArrayList<>();
                for (int i = 0; i < 8; i++) {
                    tasks.add(() -> oidcClient.findSession(seeded.sessionId()));
                }
                List<Future<Optional<OidcSessionStore.OidcSession>>> results = pool.invokeAll(tasks);
                for (Future<Optional<OidcSessionStore.OidcSession>> f : results) {
                    Optional<OidcSessionStore.OidcSession> resolved = f.get();
                    assertTrue(resolved.isPresent(), "Session must survive short access_token expiry via refresh_token");
                    assertEquals(refreshedJwt, resolved.get().accessToken());
                    assertEquals("rt-rotated-2", resolved.get().refreshToken());
                    assertEquals("initial-id-token", resolved.get().idToken());
                    assertTrue(resolved.get().principal().roles().contains("fnp8-editor"));
                }
            } finally {
                pool.shutdownNow();
            }
            assertEquals(1, tokenCalls.get(), "Single-flight refresh lock must coalesce concurrent refreshes");
            assertTrue(lastFormBody.get().contains("grant_type=refresh_token"));
            assertTrue(lastFormBody.get().contains("refresh_token=rt-initial-1"));

            // 2. Subsequent call within fresh access_token window does not hit IdP again
            assertTrue(oidcClient.findSession(seeded.sessionId()).isPresent());
            assertEquals(1, tokenCalls.get());

            // 3. When IdP revokes the refresh_token (HTTP 400 invalid_grant), session is terminated immediately
            oidcSessionStore.updateSession(
                    seeded.sessionId(),
                    stalePrincipal,
                    "expired-again-jwt",
                    "initial-id-token",
                    "rt-rotated-2",
                    Instant.now().minusSeconds(2),
                    Instant.now().plusSeconds(1800),
                    new JsonObject()
            );
            nextResponseStatus.set(400);
            nextResponseBody.set(new JsonObject().put("error", "invalid_grant").encode());
            assertTrue(oidcClient.findSession(seeded.sessionId()).isEmpty(),
                    "Revoked refresh_token must terminate OIDC session fail-closed");
            assertTrue(oidcSessionStore.find(seeded.sessionId()).isEmpty());

            // 4. Session without refresh_token still expires strictly at accessTokenExpiresAt
            OidcSessionStore.OidcSession noRefresh = oidcSessionStore.putSession(
                    stalePrincipal,
                    "no-refresh-jwt",
                    null,
                    null,
                    Instant.now().minusSeconds(2),
                    Instant.now().plusSeconds(600),
                    new JsonObject()
            );
            assertTrue(oidcClient.findSession(noRefresh.sessionId()).isEmpty());
        } finally {
            mockIdp.stop(0);
        }
    }

    private static String signTestJwt(
            KeyPair kp,
            String kid,
            String issuer,
            String audience,
            String username,
            long ttlSeconds
    ) throws Exception {
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString(
                new JsonObject().put("alg", "RS256").put("typ", "JWT").put("kid", kid).encode()
                        .getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
                new JsonObject()
                        .put("iss", issuer)
                        .put("aud", audience)
                        .put("sub", username)
                        .put("preferred_username", username)
                        .put("name", "Jane Doe")
                        .put("exp", Instant.now().plusSeconds(ttlSeconds).getEpochSecond())
                        .put("realm_access", new JsonObject().put("roles", new JsonArray().add("fnp8-editor")))
                        .encode()
                        .getBytes(StandardCharsets.UTF_8));
        String signingInput = header + "." + payload;
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String signature = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
        return signingInput + "." + signature;
    }

    private static void fillDeterministicChunk(byte[] buf, int chunkIndex) {
        int seed = (chunkIndex + 1) * 31;
        for (int i = 0; i < buf.length; i++) {
            buf[i] = (byte) ((i * 13 + seed) & 0xFF);
        }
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
