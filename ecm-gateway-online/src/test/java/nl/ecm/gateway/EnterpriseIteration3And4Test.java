package nl.ecm.gateway;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
import nl.ecm.gateway.protocol.webdav.MsDavExtEnvelopeUnwrapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Integration tests verifying Iteration 3 &amp; 4 enterprise upgrades: OpenAPI 3.1.0 completeness,
 * WebDAV RFC 4918 edge cases (Range/If-Range, If Not, subtree locks, COPY/MOVE cycles, depth-infinity
 * create policy enforcement, 64-bit envelope overflow), RBAC audit trail recording, and virtual-thread
 * lock/write concurrency safety.
 */
@QuarkusTest
class EnterpriseIteration3And4Test {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository repository;

    @Inject
    InMemoryLockManager lockManager;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void resetState() {
        repository.reset();
        repository.setReadOnly(false);
        repository.setVersioningPolicy(VersioningPolicy.LOCK_BASED);
        lockManager.clear();
    }

    @Test
    void openApiSpecCoversAllRegisteredRestEndpointsAndSchemas() throws Exception {
        HttpResponse<String> res = send("GET", "/api/v1/openapi.json", null);
        assertEquals(200, res.statusCode());

        JsonObject spec = new JsonObject(res.body());
        assertEquals("3.1.0", spec.getString("openapi"));
        JsonObject paths = spec.getJsonObject("paths");
        for (String expectedPath : List.of(
                "/api/v1/info",
                "/api/v1/auth/webdav-token",
                "/api/v1/search",
                "/api/v1/search/reindex",
                "/api/v1/search/filenet/cbr-status",
                "/api/v1/search/filenet/setup-cbr",
                "/api/v1/admin/context",
                "/api/v1/directory/groups",
                "/api/v1/directory/users",
                "/api/v1/directory/users/groups",
                "/api/v1/scopes",
                "/api/v1/scopes/{scopeId}",
                "/api/v1/acl/native",
                "/api/v1/acl/link-documents",
                "/api/v1/acl/scan-subtree",
                "/api/v1/acl/copy",
                "/api/v1/acl/replace-group",
                "/api/v1/acl/audit",
                "/api/v1/acl/audit-log"
        )) {
            assertTrue(paths.containsKey(expectedPath), "OpenAPI spec missing path: " + expectedPath);
        }
        JsonObject schemas = spec.getJsonObject("components").getJsonObject("schemas");
        assertTrue(schemas.containsKey("ErrorResponse"));
        assertTrue(schemas.containsKey("GatewayInfo"));
        assertTrue(schemas.containsKey("RoleDefinition"));
        assertTrue(schemas.containsKey("DepartmentScope"));
        assertTrue(schemas.containsKey("NativeAclRequest"));
    }

    @Test
    void getRangeHandlesMalformedRangesAndIfRangeCorrectly() throws Exception {
        assertEquals(201, send("PUT", "/range-test.txt", "0123456789").statusCode());
        HttpResponse<String> full = send("GET", "/range-test.txt", null);
        assertEquals(200, full.statusCode());
        String etag = full.headers().firstValue("ETag").orElseThrow();

        // Malformed Range returns 400 (not 500 NumberFormatException)
        assertEquals(400, send("GET", "/range-test.txt", null, "Range", "bytes=abc-def").statusCode());
        // Zero suffix returns 416 Range Not Satisfiable
        assertEquals(416, send("GET", "/range-test.txt", null, "Range", "bytes=-0").statusCode());

        // Matching strong ETag in If-Range returns 206 Partial Content
        HttpResponse<String> matched = send("GET", "/range-test.txt", null,
                "Range", "bytes=0-3", "If-Range", etag);
        assertEquals(206, matched.statusCode());
        assertEquals("0123", matched.body());

        // Mismatched ETag in If-Range falls back to full 200 OK representation
        HttpResponse<String> mismatched = send("GET", "/range-test.txt", null,
                "Range", "bytes=0-3", "If-Range", "\"stale-etag\"");
        assertEquals(200, mismatched.statusCode());
        assertEquals("0123456789", mismatched.body());
    }

    @Test
    void negatedIfHeaderAndSubtreeLocksAndCopyMoveCyclesAreBlocked() throws Exception {
        assertEquals(201, send("MKCOL", "/locked-dir", null).statusCode());
        assertEquals(201, send("MKCOL", "/locked-dir/sub", null).statusCode());
        assertEquals(201, send("PUT", "/locked-dir/sub/doc.txt", "locked-content").statusCode());

        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner>alice</D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> lockRes = send("LOCK", "/locked-dir/sub/doc.txt", lockXml);
        assertEquals(200, lockRes.statusCode());
        String lockToken = lockRes.headers().firstValue("Lock-Token").orElseThrow();

        // RFC 4918: (Not <token>) must NOT satisfy an active exclusive lock
        assertEquals(423, send("PUT", "/locked-dir/sub/doc.txt", "hijack",
                "If", "(Not " + lockToken + ")").statusCode());

        // RFC 4918: DELETE on an ancestor folder containing a locked child must return 423 Locked
        assertEquals(423, send("DELETE", "/locked-dir", null).statusCode());

        // Release lock cleanly
        assertEquals(204, send("UNLOCK", "/locked-dir/sub/doc.txt", null, "Lock-Token", lockToken).statusCode());

        // COPY / MOVE folder into its own descendant must return 403 Forbidden
        assertEquals(403, send("COPY", "/locked-dir", null,
                "Destination", baseUri.resolve("/locked-dir/sub/cycle").toString()).statusCode());
        assertEquals(403, send("MOVE", "/locked-dir", null,
                "Destination", baseUri.resolve("/locked-dir/sub/cycle").toString()).statusCode());
    }

    @Test
    void putInsideDepthInfinityLockedRestrictedFolderStillEnforcesCreatePolicy() throws Exception {
        assertEquals(201, send("MKCOL", "/archive-dir", null).statusCode());
        // Apply read-only FolderWritePolicy (allowFiles=false) on /archive-dir
        repository.updateProperties(null, DavPath.of("/archive-dir"),
                new FolderWritePolicy(false, true, List.of(), "Alleen lezen archief").toPropertyUpdates());

        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner>tester</D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> dirLock = send("LOCK", "/archive-dir", lockXml, "Depth", "infinity");
        assertEquals(200, dirLock.statusCode());
        String token = dirLock.headers().firstValue("Lock-Token").orElseThrow();

        // Submitting the parent folder's Depth: infinity lock token on a brand-new file must NOT bypass create policy!
        HttpResponse<String> putNew = send("PUT", "/archive-dir/sneak.txt", "nope", "If", "(" + token + ")");
        assertEquals(403, putNew.statusCode());
    }

    @Test
    void msDavExtEnvelopeUnwrapperRejects64BitOverflowLengths() {
        byte[] malicious = ("7fffffffffffffff" + "0000000000000000").getBytes(StandardCharsets.US_ASCII);
        DavException ex = assertThrows(DavException.class,
                () -> MsDavExtEnvelopeUnwrapper.unwrap(new ByteArrayInputStream(malicious), malicious.length));
        assertEquals(415, ex.statusCode());
    }

    @Test
    void roleAndGatewayAclMutationsWriteAuditTrailRecords() throws Exception {
        String aclPayload = new JsonObject()
                .put("path", "/")
                .put("inheritFromParent", false)
                .put("reason", "ITER4-TICKET-99")
                .put("localAssignments", new JsonArray())
                .encode();
        HttpResponse<String> saved = send("PUT", "/api/v1/acl?path=%2F", aclPayload,
                "Content-Type", "application/json", "X-Wopi-Dev-User", "elwin");
        assertEquals(200, saved.statusCode());

        HttpResponse<String> auditLog = send("GET", "/api/v1/acl/audit-log?limit=20", null,
                "X-Wopi-Dev-User", "elwin");
        assertEquals(200, auditLog.statusCode());
        assertTrue(auditLog.body().contains("SAVE_GATEWAY_ACL"));
        assertTrue(auditLog.body().contains("ITER4-TICKET-99"));
    }

    @Test
    void concurrentVirtualThreadsOnLockManagerAndRepositoryStayConsistent() throws Exception {
        GatewayPrincipal p = GatewayPrincipal.devPersona("worker", "Worker", Set.of(), Set.of());
        DavPath docPath = DavPath.of("/concurrent.txt");
        repository.putDocument(p, docPath, new ByteArrayInputStream("init".getBytes(StandardCharsets.UTF_8)), 4, "text/plain", null);

        AtomicInteger acquiredCount = new AtomicInteger();
        AtomicInteger lockedConflictCount = new AtomicInteger();
        try (ExecutorService exec = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<?>> futures = new ArrayList<>();
            for (int i = 0; i < 20; i++) {
                final int idx = i;
                futures.add(exec.submit(() -> {
                    try {
                        lockManager.acquire(docPath, "exclusive", "0", "user-" + idx, 60, "user-" + idx);
                        acquiredCount.incrementAndGet();
                    } catch (DavException de) {
                        if (de.statusCode() == 423) {
                            lockedConflictCount.incrementAndGet();
                        } else {
                            throw de;
                        }
                    }
                }));
            }
            for (Future<?> f : futures) {
                f.get();
            }
        }
        assertEquals(1, acquiredCount.get(), "Exactly one thread must win an exclusive lock race");
        assertEquals(19, lockedConflictCount.get(), "All other 19 threads must receive 423 Locked");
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
