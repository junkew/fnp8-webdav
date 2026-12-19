package nl.ecm.gateway;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Instant;
import java.util.Base64;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
import nl.ecm.gateway.protocol.wopi.WopiSessionCoordinator;
import nl.ecm.gateway.security.oidc.JwksJwtVerifier;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class WopiProtocolTest {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository repository;

    @Inject
    InMemoryLockManager lockManager;

    @Inject
    WopiSessionCoordinator sessionCoordinator;

    @Inject
    JwksJwtVerifier jwtVerifier;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void reset() throws Exception {
        repository.reset();
        repository.setReadOnly(false);
        repository.setVersioningPolicy(VersioningPolicy.MINOR_ON_PUT);
        lockManager.clear();
        sessionCoordinator.clearSessions();
        sessionCoordinator.setCheckpointIntervalOverrideSeconds(null);
        jwtVerifier.clearKeys();
        assertEquals(201, send("MKCOL", "/docs", null).statusCode());
    }

    @Test
    void wopiCheckFileInfoEnforcesRbacAndCryptographicallyVerifiesRs256Jwt() throws Exception {
        assertEquals(201, send("PUT", "/docs/plan.docx", "initial-docx-bytes").statusCode());

        // 1. Dev editor persona -> UserCanWrite = true
        JsonObject editorToken = mintToken("/docs/plan.docx", "elwin", null);
        String fileId = editorToken.getString("file_id");
        String token = editorToken.getString("access_token");

        HttpResponse<String> infoRes = send("GET", "/wopi/files/" + fileId + "?access_token=" + enc(token), null);
        assertEquals(200, infoRes.statusCode());
        JsonObject info = new JsonObject(infoRes.body());
        assertEquals("plan.docx", info.getString("BaseFileName"));
        assertTrue(info.getBoolean("UserCanWrite"));

        // 2. Dev reader-only persona -> UserCanWrite = false & LOCK rejected with 403
        JsonObject readerToken = mintToken("/docs/plan.docx", "lezer", null);
        HttpResponse<String> readerInfo = send("GET",
                "/wopi/files/" + fileId + "?access_token=" + enc(readerToken.getString("access_token")), null);
        assertFalse(new JsonObject(readerInfo.body()).getBoolean("UserCanWrite"));
        assertEquals(403, send("POST",
                "/wopi/files/" + fileId + "?access_token=" + enc(readerToken.getString("access_token")), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "lock-reader").statusCode());

        // 3. Unsigned alg=none JWT MUST be rejected with 401 (no unsigned bypass in production code!)
        String unsignedJwt = buildUnsignedJwt("attacker", new JsonArray().add("admin"));
        HttpResponse<String> unsignedRes = send("POST", "/wopi/token?path=" + enc("/docs/plan.docx"), null,
                "Authorization", "Bearer " + unsignedJwt);
        assertEquals(401, unsignedRes.statusCode());

        // 4. Real RS256 signed JWT verified via JwksJwtVerifier with IBM ISVD group -> accepted as editor
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair keyPair = kpg.generateKeyPair();
        jwtVerifier.registerStaticPublicKey("test-kid-1", keyPair.getPublic());

        String signedJwt = buildSignedRs256Jwt(keyPair, "test-kid-1", "jan.jansen", "Jan Jansen",
                new JsonArray().add("fnp8-editor"),
                new JsonArray().add("CN=FN_Editors,OU=Groups,O=ISVD"));
        JsonObject oidcToken = mintToken("/docs/plan.docx", null, "Bearer " + signedJwt);
        assertEquals("jan.jansen", oidcToken.getString("user_id"));
        assertTrue(oidcToken.getBoolean("can_write"));

        // 5. Tampered WOPI token -> 401
        assertEquals(401, send("GET", "/wopi/files/" + fileId + "?access_token=tampered.sig", null).statusCode());
    }

    @Test
    void wopiFiveMinuteReservationThrottlingAvoidsVersionSpamAndPromotesOnUnlock() throws Exception {
        assertEquals(201, send("PUT", "/docs/notes.docx", "v1-initial").statusCode());

        JsonObject tok = mintToken("/docs/notes.docx", "elwin", null);
        String fileId = tok.getString("file_id");
        String accessToken = tok.getString("access_token");

        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "collabora-lock-1").statusCode());

        for (int i = 1; i <= 3; i++) {
            HttpResponse<String> put = send("POST",
                    "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken),
                    "autosave-content-" + i,
                    "X-WOPI-Lock", "collabora-lock-1");
            assertEquals(200, put.statusCode());
            assertTrue(new JsonObject(put.body()).containsKey("LastModifiedTime"));
        }

        assertEquals("autosave-content-3", send("GET",
                "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken), null).body());

        HttpResponse<String> midTree = send("REPORT", "/docs/notes.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertFalse(midTree.body().contains("<D:version-name>1.1</D:version-name>"));
        assertTrue(midTree.body().contains("<fn:IsReservation>true</fn:IsReservation>"));

        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "UNLOCK", "X-WOPI-Lock", "collabora-lock-1").statusCode());

        HttpResponse<String> finalTree = send("REPORT", "/docs/notes.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(finalTree.body().contains("<D:version-name>2.0</D:version-name>"));
        assertFalse(finalTree.body().contains("<fn:IsReservation>true</fn:IsReservation>"));
    }

    @Test
    void wopiCheckpointIntervalZeroCommitsMinorVersionsAndPromotesOnUnlock() throws Exception {
        sessionCoordinator.setCheckpointIntervalOverrideSeconds(0L);
        assertEquals(201, send("PUT", "/docs/spec.docx", "v1").statusCode());

        JsonObject tok = mintToken("/docs/spec.docx", "elwin", null);
        String fileId = tok.getString("file_id");
        String accessToken = tok.getString("access_token");

        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "cp-lock").statusCode());
        assertEquals(200, send("POST", "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken),
                "cp-1", "X-WOPI-Lock", "cp-lock").statusCode());
        assertEquals(200, send("POST", "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken),
                "cp-2", "X-WOPI-Lock", "cp-lock").statusCode());

        HttpResponse<String> midTree = send("REPORT", "/docs/spec.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(midTree.body().contains("<D:version-name>1.1</D:version-name>"));
        assertTrue(midTree.body().contains("<D:version-name>1.2</D:version-name>"));

        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "UNLOCK", "X-WOPI-Lock", "cp-lock").statusCode());
        assertTrue(send("REPORT", "/docs/spec.docx", "<D:version-tree xmlns:D=\"DAV:\"/>").body()
                .contains("<D:version-name>2.0</D:version-name>"));
    }

    @Test
    void crossProtocolLockIsolationBetweenWebDavAndWopi() throws Exception {
        assertEquals(201, send("PUT", "/docs/shared.docx", "shared-v1").statusCode());

        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner>msword-user</D:owner>
                </D:lockinfo>
                """;
        String davToken = send("LOCK", "/docs/shared.docx", lockXml).headers().firstValue("Lock-Token").orElseThrow();

        JsonObject wopiTok = mintToken("/docs/shared.docx", "collega", null);
        String fileId = wopiTok.getString("file_id");
        String accessToken = wopiTok.getString("access_token");

        HttpResponse<String> infoWhileDavLocked = send("GET",
                "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null);
        assertFalse(new JsonObject(infoWhileDavLocked.body()).getBoolean("UserCanWrite"));

        HttpResponse<String> wopiConflict = send("POST",
                "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "collab-1");
        assertEquals(409, wopiConflict.statusCode());
        assertTrue(wopiConflict.headers().firstValue("X-WOPI-Lock").orElse("").startsWith("webdav:"));

        assertEquals(204, send("UNLOCK", "/docs/shared.docx", null, "Lock-Token", davToken).statusCode());

        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "collab-2").statusCode());
        assertEquals(423, send("PUT", "/docs/shared.docx", "word-conflict").statusCode());
        assertEquals(423, send("LOCK", "/docs/shared.docx", lockXml).statusCode());

        HttpResponse<String> ui = send("GET", "/wopi/ui?folder=/docs&user=elwin", null);
        assertEquals(200, ui.statusCode());
        assertTrue(ui.body().contains("shared.docx"));
        assertTrue(ui.body().contains("WOPI sessie"));
    }

    private JsonObject mintToken(String path, String devUser, String authHeader) throws Exception {
        String url = "/wopi/token?path=" + enc(path) + (devUser != null ? "&user=" + enc(devUser) : "");
        HttpResponse<String> res = authHeader != null
                ? send("POST", url, null, "Authorization", authHeader)
                : send("POST", url, null);
        assertEquals(200, res.statusCode(), "Expected 200 minting WOPI token: " + res.body());
        return new JsonObject(res.body());
    }

    private static String buildUnsignedJwt(String username, JsonArray roles) {
        String header = b64(new JsonObject().put("alg", "none").put("typ", "JWT").encode());
        String payload = b64(new JsonObject()
                .put("sub", username)
                .put("preferred_username", username)
                .put("exp", Instant.now().plusSeconds(600).getEpochSecond())
                .put("realm_access", new JsonObject().put("roles", roles)).encode());
        return header + "." + payload + ".";
    }

    private static String buildSignedRs256Jwt(
            KeyPair kp,
            String kid,
            String username,
            String name,
            JsonArray roles,
            JsonArray groups
    ) throws Exception {
        String header = b64(new JsonObject().put("alg", "RS256").put("typ", "JWT").put("kid", kid).encode());
        String payload = b64(new JsonObject()
                .put("sub", username)
                .put("preferred_username", username)
                .put("name", name)
                .put("exp", Instant.now().plusSeconds(600).getEpochSecond())
                .put("realm_access", new JsonObject().put("roles", roles))
                .put("groups", groups)
                .encode());
        String signingInput = header + "." + payload;
        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(kp.getPrivate());
        sig.update(signingInput.getBytes(StandardCharsets.US_ASCII));
        String signatureB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());
        return signingInput + "." + signatureB64;
    }

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String enc(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    private HttpResponse<String> send(String method, String path, String body, String... headers) throws Exception {
        HttpRequest.BodyPublisher pub = body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8);

        HttpRequest.Builder builder = HttpRequest.newBuilder()
                .uri(baseUri.resolve(path))
                .method(method, pub);
        for (int i = 0; i + 1 < headers.length; i += 2) {
            builder.header(headers[i], headers[i + 1]);
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
}
