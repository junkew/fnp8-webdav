package nl.fnp8.webdav;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import nl.fnp8.webdav.backend.memory.InMemoryDavRepository;
import nl.fnp8.webdav.protocol.lock.InMemoryLockManager;
import nl.fnp8.webdav.spi.VersioningPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@QuarkusTest
class WebDavProtocolTest {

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
    void optionsAdvertisesCapabilitiesAndMsWdvmeHeaders() throws Exception {
        HttpResponse<String> res = send("OPTIONS", "/", null);

        assertEquals(200, res.statusCode());
        String dav = res.headers().firstValue("DAV").orElse("");
        assertTrue(dav.contains("1"));
        assertTrue(dav.contains("2"));
        assertTrue(dav.contains("version-control"));

        String allow = res.headers().firstValue("Allow").orElse("");
        assertTrue(allow.contains("PROPFIND"));
        assertTrue(allow.contains("PROPPATCH"));
        assertTrue(allow.contains("LOCK"));
        assertTrue(allow.contains("UNLOCK"));
        assertTrue(allow.contains("REPORT"));
        assertTrue(allow.contains("CHECKOUT"));

        assertEquals("DAV", res.headers().firstValue("MS-Author-Via").orElse(""));
        assertTrue(res.headers().firstValue("X-MSDAVEXT").isEmpty());
    }

    @Test
    void mkcolPutGetHeadRangeAndDeleteLifecycle() throws Exception {
        assertEquals(201, send("MKCOL", "/docs", null).statusCode());

        HttpResponse<String> putCreated = send("PUT", "/docs/hello.txt", "Hello FileNet WebDAV!",
                "Content-Type", "text/plain");
        assertEquals(201, putCreated.statusCode());
        assertNotNull(putCreated.headers().firstValue("ETag").orElse(null));

        HttpResponse<String> head = send("HEAD", "/docs/hello.txt", null);
        assertEquals(200, head.statusCode());
        assertEquals("21", head.headers().firstValue("Content-Length").orElse(""));

        HttpResponse<String> get = send("GET", "/docs/hello.txt", null);
        assertEquals(200, get.statusCode());
        assertEquals("Hello FileNet WebDAV!", get.body());
        String etag = get.headers().firstValue("ETag").orElseThrow();

        // RFC 9110 If-None-Match -> 304 Not Modified (required by MS Word when clicking Enable Editing!)
        HttpResponse<String> notModified = send("GET", "/docs/hello.txt", null, "If-None-Match", etag);
        assertEquals(304, notModified.statusCode());
        assertEquals("", notModified.body());
        assertEquals(etag, notModified.headers().firstValue("ETag").orElse(""));

        HttpResponse<String> range = send("GET", "/docs/hello.txt", null, "Range", "bytes=0-4");
        assertEquals(206, range.statusCode());
        assertEquals("Hello", range.body());
        assertEquals("bytes 0-4/21", range.headers().firstValue("Content-Range").orElse(""));

        assertEquals(204, send("DELETE", "/docs/hello.txt", null).statusCode());
        assertEquals(404, send("GET", "/docs/hello.txt", null).statusCode());
    }

    @Test
    void propfindAndProppatchWithFileNetCustomNamespace() throws Exception {
        assertEquals(201, send("MKCOL", "/cases", null).statusCode());
        assertEquals(201, send("PUT", "/cases/claim.pdf", "PDF-DATA", "Content-Type", "application/pdf").statusCode());

        String proppatchBody = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:propertyupdate xmlns:D="DAV:" xmlns:fn="urn:filenet:p8:props">
                  <D:set>
                    <D:prop>
                      <fn:ZaakNummer>Z-2026-0042</fn:ZaakNummer>
                      <D:displayname>blocked</D:displayname>
                    </D:prop>
                  </D:set>
                </D:propertyupdate>
                """;
        HttpResponse<String> patch = send("PROPPATCH", "/cases/claim.pdf", proppatchBody);
        assertEquals(207, patch.statusCode());
        assertTrue(patch.body().contains("fn:ZaakNummer"));
        assertTrue(patch.body().contains("200 OK"));
        assertTrue(patch.body().contains("403 Forbidden"));

        HttpResponse<String> propfind = send("PROPFIND", "/cases", null, "Depth", "1");
        assertEquals(207, propfind.statusCode());
        assertTrue(propfind.body().contains("/cases/"));
        assertTrue(propfind.body().contains("/cases/claim.pdf"));
        assertTrue(propfind.body().contains("Z-2026-0042"));
        assertTrue(propfind.body().contains("Win32LastModifiedTime"));
    }

    @Test
    void copyAndMoveRespectOverwriteFlag() throws Exception {
        assertEquals(201, send("PUT", "/a.txt", "alpha").statusCode());
        assertEquals(201, send("PUT", "/b.txt", "beta").statusCode());

        // Overwrite: F should fail with 412 when target exists
        HttpResponse<String> copyNoOverwrite = send("COPY", "/a.txt", null,
                "Destination", baseUri.resolve("/b.txt").toString(),
                "Overwrite", "F");
        assertEquals(412, copyNoOverwrite.statusCode());

        // Overwrite: T succeeds with 204
        HttpResponse<String> copyOverwrite = send("COPY", "/a.txt", null,
                "Destination", baseUri.resolve("/b.txt").toString(),
                "Overwrite", "T");
        assertEquals(204, copyOverwrite.statusCode());
        assertEquals("alpha", send("GET", "/b.txt", null).body());

        // MOVE to new location
        HttpResponse<String> moved = send("MOVE", "/b.txt", null,
                "Destination", baseUri.resolve("/c.txt").toString());
        assertEquals(201, moved.statusCode());
        assertEquals(404, send("GET", "/b.txt", null).statusCode());
        assertEquals("alpha", send("GET", "/c.txt", null).body());
    }

    @Test
    void lockBasedVersioningMapsLockPutUnlockToCheckoutReservationCheckinAndVersionTree() throws Exception {
        assertEquals(201, send("PUT", "/report.docx", "v1-content").statusCode());

        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner>elwin</D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> lockRes = send("LOCK", "/report.docx", lockXml,
                "Timeout", "Second-600",
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0");
        assertEquals(200, lockRes.statusCode());
        String lockTokenHeader = lockRes.headers().firstValue("Lock-Token").orElseThrow();
        assertTrue(lockTokenHeader.startsWith("<opaquelocktoken:"));

        // PUT without Lock-Token must be rejected with 423 Locked
        HttpResponse<String> blockedPut = send("PUT", "/report.docx", "unauthorized-overwrite");
        assertEquals(423, blockedPut.statusCode());

        // PUT with If: (<token>) updates the Reservation
        HttpResponse<String> lockedPut = send("PUT", "/report.docx", "v2-reservation-content",
                "If", "(" + lockTokenHeader + ")");
        assertEquals(204, lockedPut.statusCode());

        // UNLOCK checks in the Reservation as version 2.0
        HttpResponse<String> unlockRes = send("UNLOCK", "/report.docx", null,
                "Lock-Token", lockTokenHeader);
        assertEquals(204, unlockRes.statusCode());
        assertEquals("v2-reservation-content", send("GET", "/report.docx", null).body());

        // RFC 3253 REPORT DAV:version-tree lists both version 1.0 and 2.0
        String reportXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:version-tree xmlns:D="DAV:"/>
                """;
        HttpResponse<String> versionTree = send("REPORT", "/report.docx", reportXml);
        assertEquals(207, versionTree.statusCode());
        assertTrue(versionTree.body().contains("<D:version-name>1.0</D:version-name>"));
        assertTrue(versionTree.body().contains("<D:version-name>2.0</D:version-name>"));
    }

    @Test
    void deltaVExplicitCheckoutUncheckoutAndCheckin() throws Exception {
        assertEquals(201, send("PUT", "/spec.txt", "initial").statusCode());
        assertEquals(200, send("CHECKOUT", "/spec.txt", null).statusCode());
        assertEquals(200, send("UNCHECKOUT", "/spec.txt", null).statusCode());

        assertEquals(200, send("CHECKOUT", "/spec.txt", null).statusCode());
        assertEquals(204, send("PUT", "/spec.txt", "revised").statusCode());
        assertEquals(201, send("CHECKIN", "/spec.txt", null).statusCode());

        String reportXml = "<D:version-tree xmlns:D=\"DAV:\"/>";
        HttpResponse<String> versions = send("REPORT", "/spec.txt", reportXml);
        assertEquals(207, versions.statusCode());
        assertTrue(versions.body().contains("<D:version-name>2.0</D:version-name>"));
    }

    @Test
    void readOnlyEnvironmentBlocksWritesAndHidesWriteMethodsInOptions() throws Exception {
        repository.setReadOnly(true);

        HttpResponse<String> opt = send("OPTIONS", "/", null);
        assertEquals(200, opt.statusCode());
        String allow = opt.headers().firstValue("Allow").orElse("");
        assertTrue(allow.contains("PROPFIND"));
        assertFalse(allow.contains("PUT"));
        assertFalse(allow.contains("DELETE"));
        assertEquals(403, send("MKCOL", "/blocked", null).statusCode());
        assertEquals(403, send("PUT", "/blocked.txt", "nope").statusCode());
    }

    @Test
    void windows11ExplorerNewFileFlowWithTaggedIfAndWin32Proppatch() throws Exception {
        // 1. Windows Explorer checks if file exists
        assertEquals(404, send("PROPFIND", "/Nieuw%20tekstdocument.txt", null,
                "Depth", "0", "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100").statusCode());

        // 2. Windows Explorer creates 0-byte placeholder via PUT
        HttpResponse<String> zeroPut = send("PUT", "/Nieuw%20tekstdocument.txt", "",
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100");
        assertEquals(201, zeroPut.statusCode());

        // 3. Windows Explorer locks the new file
        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner><D:href>DESKTOP\\demo-user</D:href></D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> lockRes = send("LOCK", "/Nieuw%20tekstdocument.txt", lockXml,
                "Depth", "0", "Timeout", "Second-3600",
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100");
        assertEquals(200, lockRes.statusCode());
        String lockToken = lockRes.headers().firstValue("Lock-Token").orElseThrow();

        // 4. Windows Explorer sends tagged-list If header with Win32 PROPPATCH
        String taggedIf = "<" + baseUri.resolve("/Nieuw%20tekstdocument.txt") + "> (" + lockToken + ")";
        String win32Patch = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:">
                  <D:set>
                    <D:prop>
                      <Z:Win32CreationTime>Sun, 06 Dec 2026 15:10:00 GMT</Z:Win32CreationTime>
                      <Z:Win32LastAccessTime>Sun, 06 Dec 2026 15:10:00 GMT</Z:Win32LastAccessTime>
                      <Z:Win32LastModifiedTime>Sun, 06 Dec 2026 15:10:00 GMT</Z:Win32LastModifiedTime>
                      <Z:Win32FileAttributes>00000020</Z:Win32FileAttributes>
                    </D:prop>
                  </D:set>
                </D:propertyupdate>
                """;
        HttpResponse<String> patchRes = send("PROPPATCH", "/Nieuw%20tekstdocument.txt", win32Patch,
                "If", taggedIf,
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100");
        assertEquals(207, patchRes.statusCode());
        assertTrue(patchRes.body().contains("200 OK"));
        assertFalse(patchRes.body().contains("403 Forbidden"));

        // 5. Windows Explorer writes real content with tagged-list If header
        HttpResponse<String> contentPut = send("PUT", "/Nieuw%20tekstdocument.txt", "Hallo vanuit Windows 11",
                "If", taggedIf,
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100");
        assertEquals(204, contentPut.statusCode());

        // 6. Windows Explorer unlocks the file -> checks in Reservation
        HttpResponse<String> unlockRes = send("UNLOCK", "/Nieuw%20tekstdocument.txt", null,
                "Lock-Token", lockToken,
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100");
        assertEquals(204, unlockRes.statusCode());
        assertEquals("Hallo vanuit Windows 11", send("GET", "/Nieuw%20tekstdocument.txt", null).body());
    }

    @Test
    void windows11MsDavExtLockTimeoutOnPutReturnsLockTokenAndChecksOut() throws Exception {
        // Windows 11 Mini-Redirector atomic lock-on-PUT (MS-WDVME §2.2.2)
        HttpResponse<String> put = send("PUT", "/ms-new.txt", "",
                "X-MSDAVEXTLockTimeout", "Second-3600",
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26300");
        assertEquals(201, put.statusCode());
        String lockToken = put.headers().firstValue("Lock-Token").orElseThrow();
        assertTrue(lockToken.startsWith("<opaquelocktoken:"));
        assertEquals("Second-3600", put.headers().firstValue("X-MSDAVEXTLockTimeout").orElse(""));

        // Follow-up write using the returned token + UNLOCK checks in v2.0
        assertEquals(204, send("PUT", "/ms-new.txt", "inhoud", "If", "(" + lockToken + ")").statusCode());
        assertEquals(204, send("UNLOCK", "/ms-new.txt", null, "Lock-Token", lockToken).statusCode());
        assertEquals("inhoud", send("GET", "/ms-new.txt", null).body());
    }

    @Test
    void lockAndUnlockWithoutPutCancelsCheckoutAndPreservesContent() throws Exception {
        assertEquals(201, send("PUT", "/readonly-open.docx", "real-docx-bytes").statusCode());

        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner>word-user</D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> lockRes = send("LOCK", "/readonly-open.docx", lockXml);
        assertEquals(200, lockRes.statusCode());
        String token = lockRes.headers().firstValue("Lock-Token").orElseThrow();

        // Client only reads without PUT, then unlocks -> must UNCHECKOUT (not create a 0-byte v2.0!)
        assertEquals("real-docx-bytes", send("GET", "/readonly-open.docx", null).body());
        assertEquals(204, send("UNLOCK", "/readonly-open.docx", null, "Lock-Token", token).statusCode());

        assertEquals("real-docx-bytes", send("GET", "/readonly-open.docx", null).body());
        HttpResponse<String> versions = send("REPORT", "/readonly-open.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertEquals(207, versions.statusCode());
        assertTrue(versions.body().contains("<D:version-name>1.0</D:version-name>"));
        assertFalse(versions.body().contains("<D:version-name>2.0</D:version-name>"));
    }

    @Test
    void minorOnPutCreatesMinorVersionsOnEachSaveAndPromotesToMajorOnUnlock() throws Exception {
        repository.setVersioningPolicy(VersioningPolicy.MINOR_ON_PUT);

        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner>word-user</D:owner>
                </D:lockinfo>
                """;

        // 1. New document flow (0-byte placeholder -> LOCK -> Ctrl+S -> Ctrl+S -> UNLOCK)
        assertEquals(201, send("PUT", "/draft.docx", "").statusCode());
        HttpResponse<String> lock1 = send("LOCK", "/draft.docx", lockXml);
        assertEquals(200, lock1.statusCode());
        String token1 = lock1.headers().firstValue("Lock-Token").orElseThrow();

        assertEquals(204, send("PUT", "/draft.docx", "draft-1", "If", "(" + token1 + ")").statusCode());
        assertEquals(204, send("PUT", "/draft.docx", "draft-2", "If", "(" + token1 + ")").statusCode());

        // Every PUT immediately commits a Minor version (0.1, 0.2, 0.3) with NO open Reservation
        HttpResponse<String> midVersions = send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertEquals(207, midVersions.statusCode());
        assertTrue(midVersions.body().contains("<D:version-name>0.1</D:version-name>"));
        assertTrue(midVersions.body().contains("<D:version-name>0.2</D:version-name>"));
        assertTrue(midVersions.body().contains("<D:version-name>0.3</D:version-name>"));
        assertFalse(midVersions.body().contains("<fn:IsReservation>true</fn:IsReservation>"));

        // Clean close (UNLOCK) promotes latest Minor version (0.3) to Major version 1.0
        assertEquals(204, send("UNLOCK", "/draft.docx", null, "Lock-Token", token1).statusCode());
        assertEquals("draft-2", send("GET", "/draft.docx", null).body());
        HttpResponse<String> v1Tree = send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(v1Tree.body().contains("<D:version-name>1.0</D:version-name>"));

        // 2. Existing document edit flow (LOCK -> Ctrl+S -> Ctrl+S -> UNLOCK -> promoted to 2.0)
        HttpResponse<String> lock2 = send("LOCK", "/draft.docx", lockXml);
        assertEquals(200, lock2.statusCode());
        String token2 = lock2.headers().firstValue("Lock-Token").orElseThrow();

        assertEquals(204, send("PUT", "/draft.docx", "edit-1", "If", "(" + token2 + ")").statusCode());
        assertEquals(204, send("PUT", "/draft.docx", "edit-2", "If", "(" + token2 + ")").statusCode());

        HttpResponse<String> editMidVersions = send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(editMidVersions.body().contains("<D:version-name>1.1</D:version-name>"));
        assertTrue(editMidVersions.body().contains("<D:version-name>1.2</D:version-name>"));
        assertFalse(editMidVersions.body().contains("<fn:IsReservation>true</fn:IsReservation>"));

        assertEquals(204, send("UNLOCK", "/draft.docx", null, "Lock-Token", token2).statusCode());
        assertEquals("edit-2", send("GET", "/draft.docx", null).body());
        HttpResponse<String> v2Tree = send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(v2Tree.body().contains("<D:version-name>2.0</D:version-name>"));

        // 3. Read-only open/close (LOCK -> GET -> UNLOCK without PUT) must keep 2.0 untouched
        HttpResponse<String> lock3 = send("LOCK", "/draft.docx", lockXml);
        String token3 = lock3.headers().firstValue("Lock-Token").orElseThrow();
        assertEquals("edit-2", send("GET", "/draft.docx", null).body());
        assertEquals(204, send("UNLOCK", "/draft.docx", null, "Lock-Token", token3).statusCode());
        HttpResponse<String> v3Tree = send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(v3Tree.body().contains("<D:version-name>2.0</D:version-name>"));
        assertFalse(v3Tree.body().contains("<D:version-name>2.1</D:version-name>"));
        assertFalse(v3Tree.body().contains("<D:version-name>3.0</D:version-name>"));
    }

    @Test
    void windows11MultipartMsDavExtPrefixEncodedPutUnwrapsPureFileContent() throws Exception {
        String propXml = "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:propertyupdate xmlns:D=\"DAV:\"/>" + "#".repeat(20);
        String pureFileContent = "PURE-PDF-BINARY-CONTENT-12345";
        String envelope = String.format("%016x", propXml.getBytes(StandardCharsets.UTF_8).length)
                + propXml
                + String.format("%016x", pureFileContent.getBytes(StandardCharsets.UTF_8).length)
                + pureFileContent;

        HttpResponse<String> put = send("PUT", "/dragged.pdf", envelope,
                "Content-Type", "multipart/MSDAVEXTPrefixEncoded",
                "X-MSDAVEXT", "PROPPATCH",
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26300");
        assertEquals(201, put.statusCode());

        // Stored document must contain ONLY the unwrapped file bytes, with zero XML/hex envelope corruption
        HttpResponse<String> get = send("GET", "/dragged.pdf", null);
        assertEquals(200, get.statusCode());
        assertEquals(pureFileContent, get.body());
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
