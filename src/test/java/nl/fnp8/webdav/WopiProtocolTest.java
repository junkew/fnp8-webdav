package nl.fnp8.webdav;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.fnp8.webdav.backend.memory.InMemoryDavRepository;
import nl.fnp8.webdav.protocol.lock.InMemoryLockManager;
import nl.fnp8.webdav.spi.VersioningPolicy;
import nl.fnp8.webdav.wopi.WopiSessionCoordinator;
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

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void reset() throws Exception {
        repository.reset();
        repository.setReadOnly(false);
        repository.setVersioningPolicy(VersioningPolicy.MINOR_ON_PUT);
        lockManager.clear();
        sessionCoordinator.clearSessions();
        sessionCoordinator.setCheckpointIntervalOverrideSeconds(null);
        assertEquals(201, send("MKCOL", "/elwin", null).statusCode());
    }

    @Test
    void wopiCheckFileInfoEnforcesRbacAndSupportsKeycloakJwtWithIsvdGroups() throws Exception {
        assertEquals(201, send("PUT", "/elwin/plan.docx", "initial-docx-bytes").statusCode());

        // 1. Dev editor persona -> UserCanWrite = true
        JsonObject editorToken = mintToken("/elwin/plan.docx", "elwin", null);
        String fileId = editorToken.getString("file_id");
        String token = editorToken.getString("access_token");

        HttpResponse<String> infoRes = send("GET", "/wopi/files/" + fileId + "?access_token=" + enc(token), null);
        assertEquals(200, infoRes.statusCode());
        JsonObject info = new JsonObject(infoRes.body());
        assertEquals("plan.docx", info.getString("BaseFileName"));
        assertEquals("elwin", info.getString("UserId"));
        assertTrue(info.getBoolean("UserCanWrite"));
        assertFalse(info.getBoolean("ReadOnly"));

        // 2. Dev reader-only persona -> UserCanWrite = false & PutFile/LOCK rejected with 403
        JsonObject readerToken = mintToken("/elwin/plan.docx", "lezer", null);
        HttpResponse<String> readerInfo = send("GET",
                "/wopi/files/" + fileId + "?access_token=" + enc(readerToken.getString("access_token")), null);
        assertEquals(200, readerInfo.statusCode());
        assertFalse(new JsonObject(readerInfo.body()).getBoolean("UserCanWrite"));

        HttpResponse<String> readerLock = send("POST",
                "/wopi/files/" + fileId + "?access_token=" + enc(readerToken.getString("access_token")), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "lock-reader");
        assertEquals(403, readerLock.statusCode());

        // 3. Simulated Keycloak JWT carrying IBM ISVD group -> recognized as editor
        String fakeJwt = buildUnsignedTestJwt("jan.jansen", "Jan Jansen",
                new JsonArray().add("fnp8-editor"),
                new JsonArray().add("CN=FN_Editors,OU=Groups,O=ISVD"));
        JsonObject oidcToken = mintToken("/elwin/plan.docx", null, "Bearer " + fakeJwt);
        assertEquals("jan.jansen", oidcToken.getString("user_id"));
        assertTrue(oidcToken.getBoolean("can_write"));

        // 4. Tampered token -> 401
        HttpResponse<String> badToken = send("GET", "/wopi/files/" + fileId + "?access_token=tampered.sig", null);
        assertEquals(401, badToken.statusCode());
    }

    @Test
    void wopiFiveMinuteReservationThrottlingAvoidsVersionSpamAndPromotesOnUnlock() throws Exception {
        assertEquals(201, send("PUT", "/elwin/notes.docx", "v1-initial").statusCode());

        JsonObject tok = mintToken("/elwin/notes.docx", "elwin", null);
        String fileId = tok.getString("file_id");
        String accessToken = tok.getString("access_token");

        // Acquire WOPI lock
        HttpResponse<String> lockRes = send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "collabora-lock-1");
        assertEquals(200, lockRes.statusCode());

        // Three rapid AutoSaves within the 300s window overwrite the Reservation without creating new versions
        for (int i = 1; i <= 3; i++) {
            HttpResponse<String> put = send("POST",
                    "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken),
                    "autosave-content-" + i,
                    "X-WOPI-Lock", "collabora-lock-1");
            assertEquals(200, put.statusCode());
            assertTrue(new JsonObject(put.body()).containsKey("LastModifiedTime"));
        }

        // GetFile returns latest Reservation content immediately
        HttpResponse<String> getRes = send("GET",
                "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken), null);
        assertEquals(200, getRes.statusCode());
        assertEquals("autosave-content-3", getRes.body());

        // No 1.1/1.2/1.3 spam versions were created yet during the 5-minute buffer
        HttpResponse<String> midTree = send("REPORT", "/elwin/notes.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertFalse(midTree.body().contains("<D:version-name>1.1</D:version-name>"));
        assertTrue(midTree.body().contains("<fn:IsReservation>true</fn:IsReservation>"));

        // UNLOCK commits the Reservation cleanly as Major version 2.0
        HttpResponse<String> unlockRes = send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "UNLOCK", "X-WOPI-Lock", "collabora-lock-1");
        assertEquals(200, unlockRes.statusCode());

        HttpResponse<String> finalTree = send("REPORT", "/elwin/notes.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(finalTree.body().contains("<D:version-name>1.0</D:version-name>"));
        assertTrue(finalTree.body().contains("<D:version-name>2.0</D:version-name>"));
        assertFalse(finalTree.body().contains("<fn:IsReservation>true</fn:IsReservation>"));
    }

    @Test
    void wopiCheckpointIntervalZeroCommitsMinorVersionsAndPromotesOnUnlock() throws Exception {
        sessionCoordinator.setCheckpointIntervalOverrideSeconds(0L);
        assertEquals(201, send("PUT", "/elwin/spec.docx", "v1").statusCode());

        JsonObject tok = mintToken("/elwin/spec.docx", "elwin", null);
        String fileId = tok.getString("file_id");
        String accessToken = tok.getString("access_token");

        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "cp-lock").statusCode());
        assertEquals(200, send("POST", "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken),
                "cp-1", "X-WOPI-Lock", "cp-lock").statusCode());
        assertEquals(200, send("POST", "/wopi/files/" + fileId + "/contents?access_token=" + enc(accessToken),
                "cp-2", "X-WOPI-Lock", "cp-lock").statusCode());

        HttpResponse<String> midTree = send("REPORT", "/elwin/spec.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(midTree.body().contains("<D:version-name>1.1</D:version-name>"));
        assertTrue(midTree.body().contains("<D:version-name>1.2</D:version-name>"));

        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "UNLOCK", "X-WOPI-Lock", "cp-lock").statusCode());
        HttpResponse<String> finalTree = send("REPORT", "/elwin/spec.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(finalTree.body().contains("<D:version-name>2.0</D:version-name>"));
    }

    @Test
    void crossProtocolLockIsolationBetweenWebDavAndWopi() throws Exception {
        assertEquals(201, send("PUT", "/elwin/shared.docx", "shared-v1").statusCode());

        // 1. WebDAV (MS Word) locks the file -> WOPI sees ReadOnly=true and LOCK returns 409 Conflict
        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner>msword-elwin</D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> davLock = send("LOCK", "/elwin/shared.docx", lockXml);
        assertEquals(200, davLock.statusCode());
        String davToken = davLock.headers().firstValue("Lock-Token").orElseThrow();

        JsonObject wopiTok = mintToken("/elwin/shared.docx", "collega", null);
        String fileId = wopiTok.getString("file_id");
        String accessToken = wopiTok.getString("access_token");

        HttpResponse<String> infoWhileDavLocked = send("GET",
                "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null);
        assertFalse(new JsonObject(infoWhileDavLocked.body()).getBoolean("UserCanWrite"));

        HttpResponse<String> wopiLockConflict = send("POST",
                "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "collab-1");
        assertEquals(409, wopiLockConflict.statusCode());
        assertTrue(wopiLockConflict.headers().firstValue("X-WOPI-Lock").orElse("").startsWith("webdav:"));

        // Unlock WebDAV
        assertEquals(204, send("UNLOCK", "/elwin/shared.docx", null, "Lock-Token", davToken).statusCode());

        // 2. Now Collabora (WOPI) locks the file -> WebDAV PUT and LOCK are blocked with 423 Locked!
        assertEquals(200, send("POST", "/wopi/files/" + fileId + "?access_token=" + enc(accessToken), null,
                "X-WOPI-Override", "LOCK", "X-WOPI-Lock", "collab-2").statusCode());

        assertEquals(423, send("PUT", "/elwin/shared.docx", "word-conflict").statusCode());
        assertEquals(423, send("LOCK", "/elwin/shared.docx", lockXml).statusCode());

        // UI launcher renders cleanly showing active WOPI lock
        HttpResponse<String> ui = send("GET", "/wopi/ui?folder=/elwin&user=elwin", null);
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

    private static String buildUnsignedTestJwt(String username, String name, JsonArray roles, JsonArray groups) {
        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        JsonObject payload = new JsonObject()
                .put("sub", username)
                .put("preferred_username", username)
                .put("name", name)
                .put("exp", Instant.now().plusSeconds(600).getEpochSecond())
                .put("realm_access", new JsonObject().put("roles", roles))
                .put("groups", groups);
        String payloadB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.encode().getBytes(StandardCharsets.UTF_8));
        return header + "." + payloadB64 + ".";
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
