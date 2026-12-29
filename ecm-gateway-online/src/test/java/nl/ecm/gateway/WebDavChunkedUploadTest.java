package nl.ecm.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.state.AppStateStoreRegistry;
import nl.ecm.gateway.security.WebDavRbacEnforcer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class WebDavChunkedUploadTest {

    private static final String TEST_USER = "service-account";

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository repository;

    @Inject
    InMemoryLockManager lockManager;

    @Inject
    WebDavRbacEnforcer rbacEnforcer;

    @Inject
    AppStateStoreRegistry stateRegistry;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void resetState() {
        repository.reset();
        repository.setReadOnly(false);
        repository.setVersioningPolicy(VersioningPolicy.MINOR_ON_PUT);
        lockManager.clear();
        rbacEnforcer.setEnforceOverride(null);
    }

    @AfterEach
    void cleanupRbac() {
        rbacEnforcer.setEnforceOverride(null);
        stateRegistry.active().deleteNodeAcl(DavPath.of("/restricted"));
    }

    @Test
    void optionsAdvertisesChunkedUploadSupport() throws Exception {
        HttpResponse<String> rootOpt = send("OPTIONS", "/", null);
        assertEquals(200, rootOpt.statusCode());
        assertEquals("1", rootOpt.headers().firstValue("OC-Chunked").orElse(""));
        assertEquals("/dav/uploads", rootOpt.headers().firstValue("X-ECM-Chunked-Upload-Prefix").orElse(""));

        HttpResponse<String> stageOpt = send("OPTIONS", "/dav/uploads", null);
        assertEquals(200, stageOpt.statusCode());
        assertEquals("1", stageOpt.headers().firstValue("OC-Chunked").orElse(""));
    }

    @Test
    void fullLifecycleDirectDestinationResumeAndCleanup() throws Exception {
        assertEquals(201, send("MKCOL", "/archive", null).statusCode());

        String txId = "tx-" + UUID.randomUUID();
        String txPath = "/dav/uploads/" + TEST_USER + "/" + txId;
        String fullContent = "CHUNK-001|CHUNK-002|CHUNK-003";
        String sha = sha256(fullContent);

        // 1. Create staging folder with OC-Total-Length and OC-Checksum
        HttpResponse<String> mkcol = send("MKCOL", txPath, null,
                "OC-Total-Length", String.valueOf(fullContent.length()),
                "OC-Checksum", "SHA256:" + sha);
        assertEquals(201, mkcol.statusCode());
        assertEquals(txId, mkcol.headers().firstValue("X-ECM-Upload-Transfer-Id").orElse(""));

        // Duplicate MKCOL returns 405 (RFC 4918: already exists -> client resumes via PROPFIND)
        assertEquals(405, send("MKCOL", txPath, null).statusCode());

        // 2. Upload chunks 00003 and 00001 out of order; verify chunk-upload rate-limit tier
        HttpResponse<String> put3 = send("PUT", txPath + "/00003", "CHUNK-003");
        assertEquals(201, put3.statusCode());
        assertEquals("chunk-upload", put3.headers().firstValue("X-RateLimit-Tier").orElse(""));
        assertNotNull(put3.headers().firstValue("ETag").orElse(null));

        HttpResponse<String> put1 = send("PUT", txPath + "/00001", "CHUNK-001|");
        assertEquals(201, put1.statusCode());

        // Staging folder never leaks into live root PROPFIND
        HttpResponse<String> rootPropfind = send("PROPFIND", "/", null, "Depth", "1");
        assertEquals(207, rootPropfind.statusCode());
        assertFalse(rootPropfind.body().contains("/dav/uploads"));

        // 3. Premature MOVE fails (missing chunk 00002), leaving staging intact for resume
        String destUrl = baseUri.resolve("/archive/bundle.txt").toString();
        HttpResponse<String> earlyMove = send("MOVE", txPath + "/.file", null, "Destination", destUrl);
        assertEquals(400, earlyMove.statusCode());

        // 4. Client runs PROPFIND to inspect already-uploaded chunks and sizes
        HttpResponse<String> resumePropfind = send("PROPFIND", txPath, null, "Depth", "1");
        assertEquals(207, resumePropfind.statusCode());
        assertTrue(resumePropfind.body().contains(txPath + "/00001"));
        assertTrue(resumePropfind.body().contains(txPath + "/00003"));
        assertFalse(resumePropfind.body().contains(txPath + "/00002"));
        assertTrue(resumePropfind.body().contains("<D:getcontentlength>10</D:getcontentlength>"));

        // HEAD on an existing chunk works too
        HttpResponse<String> head1 = send("HEAD", txPath + "/00001", null);
        assertEquals(200, head1.statusCode());
        assertEquals("10", head1.headers().firstValue("Content-Length").orElse(""));

        // 5. Upload missing chunk 00002, then retry overwrite idempotently -> 204
        assertEquals(201, send("PUT", txPath + "/00002", "BAD-CHUNK|").statusCode());
        assertEquals(204, send("PUT", txPath + "/00002", "CHUNK-002|").statusCode());

        // 6. Assemble & commit via MOVE /.file -> direct gateway destination
        HttpResponse<String> commit = send("MOVE", txPath + "/.file", null, "Destination", destUrl);
        assertEquals(201, commit.statusCode());
        assertNotNull(commit.headers().firstValue("ETag").orElse(null));
        assertNotNull(commit.headers().firstValue("OC-FileId").orElse(null));
        assertEquals("3", commit.headers().firstValue("X-ECM-Upload-Chunks").orElse(""));
        assertEquals(String.valueOf(fullContent.length()), commit.headers().firstValue("X-ECM-Upload-Bytes").orElse(""));

        // 7. Verify assembled file content & staging folder deletion
        HttpResponse<String> downloaded = send("GET", "/archive/bundle.txt", null);
        assertEquals(200, downloaded.statusCode());
        assertEquals(fullContent, downloaded.body());
        assertEquals(404, send("PROPFIND", txPath, null, "Depth", "1").statusCode());
    }

    @Test
    void nextcloudStyleDestinationOverwriteProtectionAndSecurityGuards() throws Exception {
        assertEquals(201, send("MKCOL", "/projects", null).statusCode());

        String txId = "nc-" + UUID.randomUUID();
        String txPath = "/dav/uploads/" + TEST_USER + "/" + txId;
        assertEquals(201, send("MKCOL", txPath, null).statusCode());
        assertEquals(201, send("PUT", txPath + "/00001", "Nextcloud-").statusCode());
        assertEquals(201, send("PUT", txPath + "/00002", "Compatible").statusCode());

        // PUT directly to .file is forbidden (405)
        assertEquals(405, send("PUT", txPath + "/.file", "nope").statusCode());

        // Cross-user staging path is forbidden (403)
        assertEquals(403, send("MKCOL", "/dav/uploads/other-user/" + txId, null).statusCode());

        // Cross-user Nextcloud Destination is forbidden (403)
        String wrongUserDest = baseUri.resolve("/dav/files/other-user/projects/report.txt").toString();
        assertEquals(403, send("MOVE", txPath + "/.file", null, "Destination", wrongUserDest).statusCode());

        // Cross-origin Destination is blocked (400)
        assertEquals(400, send("MOVE", txPath + "/.file", null,
                "Destination", "https://evil.example/projects/report.txt").statusCode());

        // Nextcloud-style /dav/files/{user}/... destination maps cleanly to /projects/report.txt
        String ncDest = baseUri.resolve("/dav/files/" + TEST_USER + "/projects/report.txt").toString();
        HttpResponse<String> firstCommit = send("MOVE", txPath + "/.file", null, "Destination", ncDest);
        assertEquals(201, firstCommit.statusCode());
        assertEquals("Nextcloud-Compatible", send("GET", "/projects/report.txt", null).body());

        // Overwrite: F returns 412 Precondition Failed and preserves staged chunks for retry with Overwrite: T
        String tx2 = "nc-ow-" + UUID.randomUUID();
        String tx2Path = "/dav/uploads/" + TEST_USER + "/" + tx2;
        assertEquals(201, send("MKCOL", tx2Path, null).statusCode());
        assertEquals(201, send("PUT", tx2Path + "/00001", "Updated-V2").statusCode());

        HttpResponse<String> blockedOverwrite = send("MOVE", tx2Path + "/.file", null,
                "Destination", ncDest, "Overwrite", "F");
        assertEquals(412, blockedOverwrite.statusCode());
        assertEquals(207, send("PROPFIND", tx2Path, null, "Depth", "1").statusCode());

        HttpResponse<String> allowedOverwrite = send("MOVE", tx2Path + "/.file", null,
                "Destination", ncDest, "Overwrite", "T");
        assertEquals(204, allowedOverwrite.statusCode());
        assertEquals("Updated-V2", send("GET", "/projects/report.txt", null).body());
    }

    @Test
    void enforcesDestinationRbacAndSupportsDeleteAbort() throws Exception {
        assertEquals(201, send("MKCOL", "/restricted", null).statusCode());
        stateRegistry.active().saveNodeAcl(new NodeAcl(
                DavPath.of("/restricted"),
                false,
                List.of(new AclAssignment(
                        TEST_USER,
                        AclAssignment.GranteeType.USER,
                        "viewer_meta",
                        Set.of(),
                        Set.of(),
                        null,
                        null
                )),
                null,
                "test"
        ));
        rbacEnforcer.setEnforceOverride(true);

        String txId = "rbac-" + UUID.randomUUID();
        String txPath = "/dav/uploads/" + TEST_USER + "/" + txId;
        // User can stage in their own /dav/uploads/{user} space even when RBAC is active
        assertEquals(201, send("MKCOL", txPath, null).statusCode());
        assertEquals(201, send("PUT", txPath + "/00001", "secret-payload").statusCode());

        // Committing to read-only /restricted destination is rejected with 403 Forbidden
        String restrictedDest = baseUri.resolve("/restricted/blocked.txt").toString();
        assertEquals(403, send("MOVE", txPath + "/.file", null, "Destination", restrictedDest).statusCode());

        // Client can cleanly abort via DELETE on the transfer folder
        assertEquals(204, send("DELETE", txPath, null).statusCode());
        assertEquals(404, send("PROPFIND", txPath, null, "Depth", "1").statusCode());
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

    private static String sha256(String value) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(md.digest(value.getBytes(StandardCharsets.UTF_8)));
    }
}
