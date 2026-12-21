package nl.ecm.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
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
    void mkcolPutGetHeadRangeIfNoneMatchAndDeleteLifecycle() throws Exception {
        assertEquals(201, send("MKCOL", "/docs", null).statusCode());

        HttpResponse<String> putCreated = send("PUT", "/docs/hello.txt", "Hello ECM Gateway!",
                "Content-Type", "text/plain");
        assertEquals(201, putCreated.statusCode());
        assertNotNull(putCreated.headers().firstValue("ETag").orElse(null));

        HttpResponse<String> head = send("HEAD", "/docs/hello.txt", null);
        assertEquals(200, head.statusCode());
        assertEquals("18", head.headers().firstValue("Content-Length").orElse(""));

        HttpResponse<String> get = send("GET", "/docs/hello.txt", null);
        assertEquals(200, get.statusCode());
        assertEquals("Hello ECM Gateway!", get.body());
        String etag = get.headers().firstValue("ETag").orElseThrow();

        HttpResponse<String> notModified = send("GET", "/docs/hello.txt", null, "If-None-Match", etag);
        assertEquals(304, notModified.statusCode());
        assertEquals("", notModified.body());
        assertEquals(etag, notModified.headers().firstValue("ETag").orElse(""));

        HttpResponse<String> range = send("GET", "/docs/hello.txt", null, "Range", "bytes=0-4");
        assertEquals(206, range.statusCode());
        assertEquals("Hello", range.body());
        assertEquals("bytes 0-4/18", range.headers().firstValue("Content-Range").orElse(""));

        assertEquals(204, send("DELETE", "/docs/hello.txt", null).statusCode());
        assertEquals(404, send("GET", "/docs/hello.txt", null).statusCode());
    }

    @Test
    void propfindAndProppatchWithCustomNamespace() throws Exception {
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
        // Windows WebClient (davclnt.dll) rejects fractional nanosecond timestamps in D:creationdate
        assertTrue(propfind.body().matches("(?s).*<D:creationdate>\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z</D:creationdate>.*"));
    }

    @Test
    void copyAndMoveRespectOverwriteFlag() throws Exception {
        assertEquals(201, send("PUT", "/a.txt", "alpha").statusCode());
        assertEquals(201, send("PUT", "/b.txt", "beta").statusCode());

        HttpResponse<String> copyNoOverwrite = send("COPY", "/a.txt", null,
                "Destination", baseUri.resolve("/b.txt").toString(), "Overwrite", "F");
        assertEquals(412, copyNoOverwrite.statusCode());

        HttpResponse<String> copyOverwrite = send("COPY", "/a.txt", null,
                "Destination", baseUri.resolve("/b.txt").toString(), "Overwrite", "T");
        assertEquals(204, copyOverwrite.statusCode());
        assertEquals("alpha", send("GET", "/b.txt", null).body());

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
                  <D:owner>demo-user</D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> lockRes = send("LOCK", "/report.docx", lockXml,
                "Timeout", "Second-600", "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0");
        assertEquals(200, lockRes.statusCode());
        String lockTokenHeader = lockRes.headers().firstValue("Lock-Token").orElseThrow();
        assertTrue(lockTokenHeader.startsWith("<opaquelocktoken:"));

        assertEquals(423, send("PUT", "/report.docx", "unauthorized-overwrite").statusCode());
        assertEquals(204, send("PUT", "/report.docx", "v2-reservation-content", "If", "(" + lockTokenHeader + ")").statusCode());
        assertEquals(204, send("UNLOCK", "/report.docx", null, "Lock-Token", lockTokenHeader).statusCode());
        assertEquals("v2-reservation-content", send("GET", "/report.docx", null).body());

        HttpResponse<String> versionTree = send("REPORT", "/report.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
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

        HttpResponse<String> versions = send("REPORT", "/spec.txt", "<D:version-tree xmlns:D=\"DAV:\"/>");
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
        assertEquals(404, send("PROPFIND", "/Nieuw%20tekstdocument.txt", null,
                "Depth", "0", "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100").statusCode());
        assertEquals(201, send("PUT", "/Nieuw%20tekstdocument.txt", "",
                "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100").statusCode());

        String lockXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:lockinfo xmlns:D="DAV:">
                  <D:lockscope><D:exclusive/></D:lockscope>
                  <D:locktype><D:write/></D:locktype>
                  <D:owner><D:href>DESKTOP\\demo-user</D:href></D:owner>
                </D:lockinfo>
                """;
        HttpResponse<String> lockRes = send("LOCK", "/Nieuw%20tekstdocument.txt", lockXml,
                "Depth", "0", "Timeout", "Second-3600", "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100");
        assertEquals(200, lockRes.statusCode());
        String lockToken = lockRes.headers().firstValue("Lock-Token").orElseThrow();

        String taggedIf = "<" + baseUri.resolve("/Nieuw%20tekstdocument.txt") + "> (" + lockToken + ")";
        String win32Patch = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:">
                  <D:set>
                    <D:prop>
                      <Z:Win32CreationTime>Sun, 06 Dec 2026 15:10:00 GMT</Z:Win32CreationTime>
                      <Z:Win32FileAttributes>00000020</Z:Win32FileAttributes>
                    </D:prop>
                  </D:set>
                </D:propertyupdate>
                """;
        HttpResponse<String> patchRes = send("PROPPATCH", "/Nieuw%20tekstdocument.txt", win32Patch,
                "If", taggedIf, "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100");
        assertEquals(207, patchRes.statusCode());
        assertTrue(patchRes.body().contains("200 OK"));
        assertFalse(patchRes.body().contains("403 Forbidden"));

        assertEquals(204, send("PUT", "/Nieuw%20tekstdocument.txt", "Hallo vanuit Windows 11",
                "If", taggedIf, "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100").statusCode());
        assertEquals(204, send("UNLOCK", "/Nieuw%20tekstdocument.txt", null,
                "Lock-Token", lockToken, "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26100").statusCode());
        assertEquals("Hallo vanuit Windows 11", send("GET", "/Nieuw%20tekstdocument.txt", null).body());
    }

    @Test
    void windows11MsDavExtLockTimeoutOnPutReturnsLockTokenAndChecksOut() throws Exception {
        HttpResponse<String> put = send("PUT", "/ms-new.txt", "",
                "X-MSDAVEXTLockTimeout", "Second-3600", "User-Agent", "Microsoft-WebDAV-MiniRedir/10.0.26300");
        assertEquals(201, put.statusCode());
        String lockToken = put.headers().firstValue("Lock-Token").orElseThrow();
        assertTrue(lockToken.startsWith("<opaquelocktoken:"));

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
        String token = lockRes.headers().firstValue("Lock-Token").orElseThrow();

        assertEquals("real-docx-bytes", send("GET", "/readonly-open.docx", null).body());
        assertEquals(204, send("UNLOCK", "/readonly-open.docx", null, "Lock-Token", token).statusCode());
        assertEquals("real-docx-bytes", send("GET", "/readonly-open.docx", null).body());

        HttpResponse<String> versions = send("REPORT", "/readonly-open.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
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

        assertEquals(201, send("PUT", "/draft.docx", "").statusCode());
        String token1 = send("LOCK", "/draft.docx", lockXml).headers().firstValue("Lock-Token").orElseThrow();
        assertEquals(204, send("PUT", "/draft.docx", "draft-1", "If", "(" + token1 + ")").statusCode());
        assertEquals(204, send("PUT", "/draft.docx", "draft-2", "If", "(" + token1 + ")").statusCode());

        HttpResponse<String> mid = send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertTrue(mid.body().contains("<D:version-name>0.1</D:version-name>"));
        assertTrue(mid.body().contains("<D:version-name>0.3</D:version-name>"));
        assertFalse(mid.body().contains("<fn:IsReservation>true</fn:IsReservation>"));

        assertEquals(204, send("UNLOCK", "/draft.docx", null, "Lock-Token", token1).statusCode());
        assertTrue(send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>").body().contains("<D:version-name>1.0</D:version-name>"));

        String token2 = send("LOCK", "/draft.docx", lockXml).headers().firstValue("Lock-Token").orElseThrow();
        assertEquals(204, send("PUT", "/draft.docx", "edit-1", "If", "(" + token2 + ")").statusCode());
        assertEquals(204, send("PUT", "/draft.docx", "edit-2", "If", "(" + token2 + ")").statusCode());
        assertEquals(204, send("UNLOCK", "/draft.docx", null, "Lock-Token", token2).statusCode());
        assertTrue(send("REPORT", "/draft.docx", "<D:version-tree xmlns:D=\"DAV:\"/>").body().contains("<D:version-name>2.0</D:version-name>"));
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
        assertEquals(pureFileContent, send("GET", "/dragged.pdf", null).body());
    }

    @Test
    void msOfficeSafeSavePreservesDocumentVersionSeriesAndBlocksLockFilePollution() throws Exception {
        // 1. Existing real document in ECM (version 1.0, original ECM ID)
        assertEquals(201, send("PUT", "/contract.docx", "ORIGINAL-V1-CONTENT").statusCode());
        String originalId = repository.find(null, nl.ecm.gateway.core.domain.DavPath.of("/contract.docx"))
                .orElseThrow().id();

        // 2. MS Word opens document -> creates ~$contract.docx lock file (must NEVER touch ECM backend!)
        assertEquals(201, send("PUT", "/~$contract.docx", "jdoe-lock-owner").statusCode());
        assertEquals(200, send("HEAD", "/~$contract.docx", null).statusCode());
        assertEquals("jdoe-lock-owner", send("GET", "/~$contract.docx", null).body());
        assertTrue(repository.find(null, nl.ecm.gateway.core.domain.DavPath.of("/~$contract.docx")).isEmpty());

        // 3. MS Word Ctrl+S Safe-Save atomic replace sequence (exact Windows MiniRedir trace):
        //    a) PUT /5C9D8481.tmp (0-byte + actual updated bytes) -> staged, never in ECM
        assertEquals(201, send("PUT", "/5C9D8481.tmp", "").statusCode());
        assertEquals(204, send("PUT", "/5C9D8481.tmp", "UPDATED-V2-WORD-CONTENT").statusCode());
        assertTrue(repository.find(null, nl.ecm.gateway.core.domain.DavPath.of("/5C9D8481.tmp")).isEmpty());

        //    b) MOVE /contract.docx -> /6764208E.tmp (virtual backup -> original untouched in ECM!)
        assertEquals(201, send("MOVE", "/contract.docx", null,
                "Destination", baseUri.resolve("/6764208E.tmp").toString()).statusCode());
        assertTrue(repository.find(null, nl.ecm.gateway.core.domain.DavPath.of("/contract.docx")).isPresent());
        assertTrue(repository.find(null, nl.ecm.gateway.core.domain.DavPath.of("/6764208E.tmp")).isEmpty());

        //    c) MOVE /5C9D8481.tmp -> /contract.docx (commits as true new ECM version, preserving original ID!)
        int commitStatus = send("MOVE", "/5C9D8481.tmp", null,
                "Destination", baseUri.resolve("/contract.docx").toString(),
                "Overwrite", "F").statusCode();
        assertTrue(commitStatus == 201 || commitStatus == 204);

        //    d) PROPFIND + DELETE /6764208E.tmp (backup cleanup -> original /contract.docx stays intact!)
        assertEquals(207, send("PROPFIND", "/6764208E.tmp", null, "Depth", "0").statusCode());
        assertEquals(204, send("DELETE", "/6764208E.tmp", null).statusCode());

        //    e) Close Word -> DELETE /~$contract.docx
        assertEquals(204, send("DELETE", "/~$contract.docx", null).statusCode());

        // 4. Verify ECM truth: SAME original document ID, UPDATED content, VersionSeries 1.0 -> 2.0, zero temp junk!
        var updatedNode = repository.find(null, nl.ecm.gateway.core.domain.DavPath.of("/contract.docx")).orElseThrow();
        assertEquals(originalId, updatedNode.id());
        assertEquals("UPDATED-V2-WORD-CONTENT", send("GET", "/contract.docx", null).body());

        HttpResponse<String> versions = send("REPORT", "/contract.docx", "<D:version-tree xmlns:D=\"DAV:\"/>");
        assertEquals(207, versions.statusCode());
        assertTrue(versions.body().contains("<D:version-name>1.0</D:version-name>"));
        assertTrue(versions.body().contains("<D:version-name>2.0</D:version-name>"));

        // 5. Excel 8-hex temp file (7B4E2100) + LibreOffice lock file (.~lock.budget.xlsx#) also intercepted cleanly
        assertEquals(201, send("PUT", "/budget.xlsx", "EXCEL-V1").statusCode());
        assertEquals(201, send("PUT", "/.~lock.budget.xlsx%23", "lo-lock").statusCode());
        assertEquals(201, send("PUT", "/7B4E2100", "EXCEL-V2").statusCode());
        assertTrue(repository.find(null, nl.ecm.gateway.core.domain.DavPath.of("/7B4E2100")).isEmpty());
        int excelCommit = send("MOVE", "/7B4E2100", null,
                "Destination", baseUri.resolve("/budget.xlsx").toString()).statusCode();
        assertTrue(excelCommit == 201 || excelCommit == 204);
        assertEquals("EXCEL-V2", send("GET", "/budget.xlsx", null).body());
        assertEquals(204, send("DELETE", "/.~lock.budget.xlsx%23", null).statusCode());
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
