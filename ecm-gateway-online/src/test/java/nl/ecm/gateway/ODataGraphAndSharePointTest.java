package nl.ecm.gateway;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.filenet.FileNetDavRepository;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.ChildQueryHint;
import nl.ecm.gateway.core.lock.InMemoryLockManager;
import nl.ecm.gateway.protocol.odata.ODataFilterEvaluator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end integration tests for:
 * <ul>
 *   <li>OASIS OData v4 / Microsoft Graph Files &amp; Folders ({@code /graph/v1.0/drives/...})</li>
 *   <li>SharePoint 2013/2016 On-Premise OData v3 Verbose &amp; SharePoint Online OData v4 ({@code /_api/web/...})</li>
 *   <li>Cross-protocol consistency with WebDAV locks, DLP policies, FileNet custom properties, and REST v1 OData queries</li>
 * </ul>
 */
@QuarkusTest
class ODataGraphAndSharePointTest {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository repository;

    @Inject
    InMemoryLockManager lockManager;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void reset() {
        repository.reset();
        repository.setReadOnly(false);
        lockManager.clear();
    }

    @Test
    void graphODataFullFolderFileCrudQueryAndMetadataWork() throws Exception {
        // 1. OData v4 CSDL $metadata XML
        HttpResponse<String> meta = send("GET", "/graph/v1.0/$metadata", null, Map.of());
        assertEquals(200, meta.statusCode());
        assertEquals("4.0", meta.headers().firstValue("OData-Version").orElse(""));
        assertTrue(meta.body().contains("EntityType Name=\"driveItem\""));

        // 2. List drives & resolve default drive
        HttpResponse<String> drivesRes = send("GET", "/graph/v1.0/drives?$count=true", null, Map.of());
        assertEquals(200, drivesRes.statusCode());
        JsonObject drivesJson = new JsonObject(drivesRes.body());
        assertTrue(drivesJson.getInteger("@odata.count") >= 1);
        assertEquals("default", drivesJson.getJsonArray("value").getJsonObject(0).getString("id"));

        // 3. Create folders (including conflictBehavior=rename)
        HttpResponse<String> mk1 = send("POST", "/graph/v1.0/drives/default/root/children",
                new JsonObject().put("name", "Klanten").put("folder", new JsonObject()).encode(),
                Map.of("Content-Type", "application/json"));
        assertEquals(201, mk1.statusCode());
        String folderId = new JsonObject(mk1.body()).getString("id");
        assertNotNull(folderId);

        HttpResponse<String> conflictFail = send("POST", "/graph/v1.0/drives/default/root/children",
                new JsonObject().put("name", "Klanten").put("folder", new JsonObject())
                        .put("@microsoft.graph.conflictBehavior", "fail").encode(),
                Map.of("Content-Type", "application/json"));
        assertEquals(409, conflictFail.statusCode());

        HttpResponse<String> conflictRename = send("POST", "/graph/v1.0/drives/default/root/children",
                new JsonObject().put("name", "Klanten").put("folder", new JsonObject())
                        .put("@microsoft.graph.conflictBehavior", "rename").encode(),
                Map.of("Content-Type", "application/json"));
        assertEquals(201, conflictRename.statusCode());
        assertEquals("Klanten 1", new JsonObject(conflictRename.body()).getString("name"));

        // 4. Upload files via path-based addressing & update listItem/fields
        HttpResponse<String> up1 = send("PUT", "/graph/v1.0/drives/default/root:/Klanten/factuur-2026.pdf:/content",
                "PDF-FACTUUR-INHOUD-12345", Map.of("Content-Type", "application/pdf"));
        assertEquals(201, up1.statusCode());
        JsonObject doc1 = new JsonObject(up1.body());
        String doc1Id = doc1.getString("id");
        String doc1Etag = doc1.getString("eTag");

        HttpResponse<String> up2 = send("PUT", "/graph/v1.0/drives/default/root:/Klanten/notitie.txt:/content",
                "kort", Map.of("Content-Type", "text/plain"));
        assertEquals(201, up2.statusCode());

        HttpResponse<String> patchFields = send("PATCH",
                "/graph/v1.0/drives/default/items/" + doc1Id + "/listItem/fields",
                new JsonObject().put("ZaakNummer", "Z-2026-888").put("Vertrouwelijkheid", "Vertrouwelijk").encode(),
                Map.of("Content-Type", "application/json"));
        assertEquals(200, patchFields.statusCode());
        assertEquals("Z-2026-888", new JsonObject(patchFields.body()).getString("ZaakNummer"));

        // 5. ID-based lookup with $expand=listItem,versions,permissions
        HttpResponse<String> byId = send("GET",
                "/graph/v1.0/drives/default/items/" + doc1Id + "?$expand=listItem,versions,permissions",
                null, Map.of());
        assertEquals(200, byId.statusCode());
        JsonObject expanded = new JsonObject(byId.body());
        assertEquals("factuur-2026.pdf", expanded.getString("name"));
        assertEquals("Z-2026-888", expanded.getJsonObject("listItem").getJsonObject("fields").getString("ZaakNummer"));
        assertFalse(expanded.getJsonArray("versions").isEmpty());
        assertFalse(expanded.getJsonArray("permissions").isEmpty());

        // 6. OData v4 $filter, $orderby, $select, $top + @odata.nextLink, $count
        String filter = URLEncoder.encode("startswith(name,'factuur') and size gt 10 and fields/ZaakNummer eq 'Z-2026-888'",
                StandardCharsets.UTF_8);
        HttpResponse<String> filtered = send("GET",
                "/graph/v1.0/drives/default/items/" + folderId + "/children?$filter=" + filter + "&$select=id,name,size&$count=true",
                null, Map.of());
        assertEquals(200, filtered.statusCode());
        JsonObject filteredJson = new JsonObject(filtered.body());
        assertEquals(1, filteredJson.getInteger("@odata.count"));
        JsonObject first = filteredJson.getJsonArray("value").getJsonObject(0);
        assertEquals("factuur-2026.pdf", first.getString("name"));
        assertFalse(first.containsKey("parentReference"), "$select must project only requested fields");

        HttpResponse<String> paged = send("GET",
                "/graph/v1.0/drives/default/root:/Klanten:/children?$orderby=" + URLEncoder.encode("name desc", StandardCharsets.UTF_8)
                        + "&$top=1&$count=true",
                null, Map.of());
        assertEquals(200, paged.statusCode());
        JsonObject pagedJson = new JsonObject(paged.body());
        assertEquals(2, pagedJson.getInteger("@odata.count"));
        assertEquals("notitie.txt", pagedJson.getJsonArray("value").getJsonObject(0).getString("name"));
        assertNotNull(pagedJson.getString("@odata.nextLink"));

        // 7. Optimistic concurrency (If-Match mismatch -> 412) + Rename via PATCH
        HttpResponse<String> stalePatch = send("PATCH", "/graph/v1.0/drives/default/items/" + doc1Id,
                new JsonObject().put("name", "hernoemd.pdf").encode(),
                Map.of("Content-Type", "application/json", "If-Match", "\"stale-etag\""));
        assertEquals(412, stalePatch.statusCode());

        HttpResponse<String> renameOk = send("PATCH", "/graph/v1.0/drives/default/items/" + doc1Id,
                new JsonObject().put("name", "factuur-definitief.pdf").encode(),
                Map.of("Content-Type", "application/json", "If-Match", doc1Etag));
        assertEquals(200, renameOk.statusCode());
        assertEquals("factuur-definitief.pdf", new JsonObject(renameOk.body()).getString("name"));

        // 8. Copy + Search + Download + Delete
        HttpResponse<String> copyRes = send("POST", "/graph/v1.0/drives/default/items/" + doc1Id + "/copy",
                new JsonObject().put("name", "factuur-kopie.pdf").encode(),
                Map.of("Content-Type", "application/json"));
        assertEquals(202, copyRes.statusCode());

        HttpResponse<String> searchRes = send("GET", "/graph/v1.0/drives/default/root/search(q='factuur')", null, Map.of());
        assertEquals(200, searchRes.statusCode());
        assertTrue(new JsonObject(searchRes.body()).getJsonArray("value").size() >= 2);

        HttpResponse<String> dlRes = send("GET", "/graph/v1.0/drives/default/items/" + doc1Id + "/content", null, Map.of());
        assertEquals(200, dlRes.statusCode());
        assertEquals("PDF-FACTUUR-INHOUD-12345", dlRes.body());

        HttpResponse<String> delRes = send("DELETE", "/graph/v1.0/drives/default/root:/Klanten/factuur-kopie.pdf:", null, Map.of());
        assertEquals(204, delRes.statusCode());
    }

    @Test
    void graphResumableUploadSessionAndDeltaAndWebDavLockCoexistenceWork() throws Exception {
        // 1. Resumable upload session (2 chunks -> 202 then 201)
        assertEquals(201, send("MKCOL", "/Sync", null, Map.of()).statusCode());
        HttpResponse<String> createSession = send("POST",
                "/graph/v1.0/drives/default/root:/Sync/chunked.txt:/createUploadSession",
                new JsonObject().put("item", new JsonObject().put("mimeType", "text/plain")).encode(),
                Map.of("Content-Type", "application/json"));
        assertEquals(200, createSession.statusCode());
        String uploadUrl = new JsonObject(createSession.body()).getString("uploadUrl");
        String uploadPath = URI.create(uploadUrl).getPath();

        HttpResponse<String> chunk1 = send("PUT", uploadPath, "HELLO-",
                Map.of("Content-Range", "bytes 0-5/11"));
        assertEquals(202, chunk1.statusCode());
        assertEquals("6-", new JsonObject(chunk1.body()).getJsonArray("nextExpectedRanges").getString(0));

        HttpResponse<String> chunk2 = send("PUT", uploadPath, "WORLD",
                Map.of("Content-Range", "bytes 6-10/11"));
        assertEquals(201, chunk2.statusCode());
        assertEquals("chunked.txt", new JsonObject(chunk2.body()).getString("name"));
        assertEquals("HELLO-WORLD", send("GET", "/Sync/chunked.txt", null, Map.of()).body());

        // 2. Delta query returns @odata.deltaLink and only picks up newer changes on next call
        HttpResponse<String> delta1 = send("GET", "/graph/v1.0/drives/default/root/delta", null, Map.of());
        assertEquals(200, delta1.statusCode());
        String deltaLink = new JsonObject(delta1.body()).getString("@odata.deltaLink");
        assertNotNull(deltaLink);
        URI deltaUri = URI.create(deltaLink);

        Thread.sleep(20);
        assertEquals(201, send("PUT", "/Sync/nieuw-na-delta.txt", "vers", Map.of()).statusCode());
        HttpResponse<String> delta2 = send("GET", deltaUri.getPath() + "?" + deltaUri.getRawQuery(), null, Map.of());
        assertEquals(200, delta2.statusCode());
        JsonArray deltaItems = new JsonObject(delta2.body()).getJsonArray("value");
        assertTrue(deltaItems.stream().map(o -> ((JsonObject) o).getString("name")).anyMatch("nieuw-na-delta.txt"::equals));

        // 3. Cross-protocol locking: WebDAV LOCK blocks Graph PUT/content with 423 resourceLocked
        String lockXml = "<?xml version=\"1.0\"?><D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>explorer</D:owner></D:lockinfo>";
        HttpResponse<String> lockRes = send("LOCK", "/Sync/chunked.txt", lockXml, Map.of("Content-Type", "application/xml"));
        assertEquals(200, lockRes.statusCode());
        String lockToken = lockRes.headers().firstValue("Lock-Token").orElseThrow();

        HttpResponse<String> blockedPut = send("PUT", "/graph/v1.0/drives/default/root:/Sync/chunked.txt:/content",
                "CONFLICT", Map.of("Content-Type", "text/plain"));
        assertEquals(423, blockedPut.statusCode());
        assertEquals("resourceLocked", new JsonObject(blockedPut.body()).getJsonObject("error").getString("code"));

        // Unlock via WebDAV -> Graph checkout/checkin works cleanly
        assertEquals(204, send("UNLOCK", "/Sync/chunked.txt", null, Map.of("Lock-Token", lockToken)).statusCode());
        assertEquals(204, send("POST", "/graph/v1.0/drives/default/root:/Sync/chunked.txt:/checkout", "{}",
                Map.of("Content-Type", "application/json")).statusCode());
        assertEquals(204, send("POST", "/graph/v1.0/drives/default/root:/Sync/chunked.txt:/checkin",
                new JsonObject().put("checkInAs", "published").encode(),
                Map.of("Content-Type", "application/json")).statusCode());
    }

    @Test
    void sharePoint2013VerboseAndSharePointOnlineEndpointsAndRestV1ODataWork() throws Exception {
        Map<String, String> sp2013Verbose = Map.of(
                "Accept", "application/json;odata=verbose",
                "Content-Type", "application/json;odata=verbose"
        );

        // 1. SharePoint 2013/2016 contextinfo digest & web info (OData v3 Verbose {"d": ...})
        HttpResponse<String> ctxInfo = send("POST", "/_api/contextinfo", "", sp2013Verbose);
        assertEquals(200, ctxInfo.statusCode());
        JsonObject ctxJson = new JsonObject(ctxInfo.body());
        assertNotNull(ctxJson.getJsonObject("d").getJsonObject("GetContextWebInformation").getString("FormDigestValue"));

        HttpResponse<String> webInfo = send("GET", "/_api/web", null, sp2013Verbose);
        assertEquals(200, webInfo.statusCode());
        assertEquals("SP.Web", new JsonObject(webInfo.body()).getJsonObject("d").getJsonObject("__metadata").getString("type"));

        // 2. Create folder & upload file via SharePoint 2013/2016 GetFolderByServerRelativeUrl + Files/Add
        HttpResponse<String> mkFolder = send("POST", "/_api/web/Folders",
                new JsonObject().put("ServerRelativeUrl", "/SP2013").encode(), sp2013Verbose);
        assertEquals(201, mkFolder.statusCode());
        assertEquals("/SP2013", new JsonObject(mkFolder.body()).getJsonObject("d").getString("ServerRelativeUrl"));

        HttpResponse<String> addFile = send("POST",
                "/_api/web/GetFolderByServerRelativeUrl('/SP2013')/Files/Add(url='nota.txt',overwrite=true)",
                "SharePoint 2013 inhoud",
                Map.of("Accept", "application/json;odata=verbose", "Content-Type", "text/plain"));
        assertEquals(200, addFile.statusCode());
        String uniqueId = new JsonObject(addFile.body()).getJsonObject("d").getString("UniqueId");
        assertNotNull(uniqueId);

        // 3. SharePoint 2013 OData v3 $filter=substringof('nota',Name) returns d.results
        String spFilter = URLEncoder.encode("substringof('nota',Name)", StandardCharsets.UTF_8);
        HttpResponse<String> listFiles = send("GET",
                "/_api/web/GetFolderByServerRelativeUrl('/SP2013')/Files?$filter=" + spFilter,
                null, Map.of("Accept", "application/json;odata=verbose"));
        assertEquals(200, listFiles.statusCode());
        JsonArray results = new JsonObject(listFiles.body()).getJsonObject("d").getJsonArray("results");
        assertEquals(1, results.size());
        assertEquals("nota.txt", results.getJsonObject(0).getString("Name"));

        // 4. SharePoint 2013 X-HTTP-Method: MERGE metadata update + Download /$value
        HttpResponse<String> mergeMeta = send("POST",
                "/_api/web/GetFileByServerRelativeUrl('/SP2013/nota.txt')/ListItemAllFields",
                new JsonObject().put("ZaakNummer", "SP-2013-42").encode(),
                Map.of("Accept", "application/json;odata=verbose", "Content-Type", "application/json", "X-HTTP-Method", "MERGE"));
        assertEquals(204, mergeMeta.statusCode());

        HttpResponse<String> readMeta = send("GET",
                "/_api/web/GetFileByServerRelativeUrl('/SP2013/nota.txt')/ListItemAllFields",
                null, Map.of("Accept", "application/json;odata=verbose"));
        assertEquals(200, readMeta.statusCode());
        assertEquals("SP-2013-42", new JsonObject(readMeta.body()).getJsonObject("d").getString("ZaakNummer"));

        HttpResponse<String> valRes = send("GET",
                "/_api/web/GetFileByServerRelativeUrl('/SP2013/nota.txt')/$value", null, Map.of());
        assertEquals(200, valRes.statusCode());
        assertEquals("SharePoint 2013 inhoud", valRes.body());

        // 5. CheckOut / CheckIn / Versions / CopyTo / MoveTo
        assertEquals(200, send("POST", "/_api/web/GetFileByServerRelativeUrl('/SP2013/nota.txt')/CheckOut()", "", sp2013Verbose).statusCode());
        assertEquals(200, send("POST", "/_api/web/GetFileByServerRelativeUrl('/SP2013/nota.txt')/CheckIn(comment='def',checkintype=1)", "", sp2013Verbose).statusCode());
        HttpResponse<String> versions = send("GET", "/_api/web/GetFileByServerRelativeUrl('/SP2013/nota.txt')/Versions", null, sp2013Verbose);
        assertEquals(200, versions.statusCode());
        assertFalse(new JsonObject(versions.body()).getJsonObject("d").getJsonArray("results").isEmpty());

        assertEquals(200, send("POST",
                "/_api/web/GetFileByServerRelativeUrl('/SP2013/nota.txt')/CopyTo(strnewurl='/SP2013/kopie.txt',boverwrite=true)",
                "", sp2013Verbose).statusCode());

        // 6. SharePoint Online (/sites/juridisch/_api/web/GetFileById + GetFolderByServerRelativePath, OData v4 JSON)
        HttpResponse<String> spOnlineById = send("GET",
                "/sites/juridisch/_api/web/GetFileById('" + uniqueId + "')",
                null, Map.of("Accept", "application/json;odata=nometadata"));
        assertEquals(200, spOnlineById.statusCode());
        assertEquals("nota.txt", new JsonObject(spOnlineById.body()).getString("Name"));

        HttpResponse<String> spOnlineList = send("GET",
                "/sites/juridisch/_api/web/GetFolderByServerRelativePath(decodedurl='/sites/juridisch/SP2013')/Files",
                null, Map.of("Accept", "application/json"));
        assertEquals(200, spOnlineList.statusCode());
        assertEquals(2, new JsonObject(spOnlineList.body()).getJsonArray("value").size());

        // 7. REST /api/v1/nodes/children also supports OData v4 $filter, $orderby, $top, $count
        String v1Filter = URLEncoder.encode("startswith(name,'kopie')", StandardCharsets.UTF_8);
        HttpResponse<String> v1Res = send("GET",
                "/api/v1/nodes/children?path=/SP2013&$filter=" + v1Filter + "&$count=true&$top=10",
                null, Map.of("X-Dev-User", "elwin"));
        assertEquals(200, v1Res.statusCode());
        JsonObject v1Json = new JsonObject(v1Res.body());
        assertEquals(1, v1Json.getInteger("@odata.count"));
        assertEquals("kopie.txt", v1Json.getJsonArray("items").getJsonObject(0).getString("name"));

        // 8. SharePoint 2013 X-HTTP-Method: DELETE
        assertEquals(200, send("POST", "/_api/web/GetFileByServerRelativeUrl('/SP2013/kopie.txt')",
                "", Map.of("X-HTTP-Method", "DELETE")).statusCode());
    }

    @Test
    void graphBatchAndSharePointListsAndFileNetFilterPushdownAndOpenApiWork() throws Exception {
        // 1. OData JSON $batch with dependsOn success + 424 Failed Dependency on failed prerequisite
        JsonObject batchPayload = new JsonObject().put("requests", new JsonArray()
                .add(new JsonObject()
                        .put("id", "1")
                        .put("method", "POST")
                        .put("url", "/drives/default/root/children")
                        .put("body", new JsonObject().put("name", "BatchMap").put("folder", new JsonObject())))
                .add(new JsonObject()
                        .put("id", "2")
                        .put("dependsOn", new JsonArray().add("1"))
                        .put("method", "GET")
                        .put("url", "/drives/default/root:/BatchMap:"))
                .add(new JsonObject()
                        .put("id", "3")
                        .put("method", "GET")
                        .put("url", "/drives/default/root:/BestaatNiet:"))
                .add(new JsonObject()
                        .put("id", "4")
                        .put("dependsOn", new JsonArray().add("3"))
                        .put("method", "GET")
                        .put("url", "/drives/default/drives")));

        HttpResponse<String> batchRes = send("POST", "/graph/v1.0/$batch", batchPayload.encode(),
                Map.of("Content-Type", "application/json"));
        assertEquals(200, batchRes.statusCode());
        JsonArray responses = new JsonObject(batchRes.body()).getJsonArray("responses");
        assertEquals(4, responses.size());
        assertEquals(201, responses.getJsonObject(0).getInteger("status"));
        assertEquals(200, responses.getJsonObject(1).getInteger("status"));
        assertEquals("BatchMap", responses.getJsonObject(1).getJsonObject("body").getString("name"));
        assertEquals(404, responses.getJsonObject(2).getInteger("status"));
        assertEquals(424, responses.getJsonObject(3).getInteger("status"));

        // Batch > 20 requests rejected with 400
        JsonArray tooMany = new JsonArray();
        for (int i = 0; i < 21; i++) {
            tooMany.add(new JsonObject().put("id", String.valueOf(i)).put("method", "GET").put("url", "/drives"));
        }
        assertEquals(400, send("POST", "/graph/v1.0/$batch",
                new JsonObject().put("requests", tooMany).encode(),
                Map.of("Content-Type", "application/json")).statusCode());

        // 2. SharePoint Lists & Lists/GetByTitle('Documents')/Items + RootFolder + MERGE + DELETE
        assertEquals(201, send("PUT", "/BatchMap/besluit-2026.pdf", "BESLUIT-PDF", Map.of()).statusCode());
        HttpResponse<String> listsRes = send("GET", "/_api/web/Lists", null,
                Map.of("Accept", "application/json;odata=verbose"));
        assertEquals(200, listsRes.statusCode());
        assertFalse(new JsonObject(listsRes.body()).getJsonObject("d").getJsonArray("results").isEmpty());

        HttpResponse<String> libMeta = send("GET", "/_api/web/Lists/GetByTitle('Documents')", null,
                Map.of("Accept", "application/json"));
        assertEquals(200, libMeta.statusCode());
        assertEquals(101, new JsonObject(libMeta.body()).getInteger("BaseTemplate"));

        String listFilter = URLEncoder.encode("FSObjType eq 0 and substringof('besluit',FileLeafRef)", StandardCharsets.UTF_8);
        HttpResponse<String> libItems = send("GET",
                "/_api/web/Lists/GetByTitle('Documents')/Items?$filter=" + listFilter + "&$expand=File",
                null, Map.of("Accept", "application/json"));
        assertEquals(200, libItems.statusCode());
        JsonArray itemArr = new JsonObject(libItems.body()).getJsonArray("value");
        assertEquals(1, itemArr.size());
        JsonObject spItem = itemArr.getJsonObject(0);
        String itemId = spItem.getString("UniqueId");
        assertEquals("besluit-2026.pdf", spItem.getString("FileLeafRef"));
        assertNotNull(spItem.getJsonObject("File"));

        assertEquals(204, send("POST", "/_api/web/Lists/GetByTitle('Documents')/Items('" + itemId + "')",
                new JsonObject().put("ZaakNummer", "Z-LIST-99").encode(),
                Map.of("Content-Type", "application/json", "X-HTTP-Method", "MERGE")).statusCode());
        HttpResponse<String> itemById = send("GET",
                "/_api/web/Lists/GetByTitle('Documents')/Items('" + itemId + "')",
                null, Map.of("Accept", "application/json"));
        assertEquals(200, itemById.statusCode());
        assertEquals("Z-LIST-99", new JsonObject(itemById.body()).getString("ZaakNummer"));

        HttpResponse<String> rootFolders = send("GET",
                "/_api/web/Lists/GetByTitle('Documents')/RootFolder/Folders",
                null, Map.of("Accept", "application/json"));
        assertEquals(200, rootFolders.statusCode());
        assertEquals(1, new JsonObject(rootFolders.body()).getJsonArray("value").size());

        HttpResponse<String> listFileAdd = send("POST",
                "/_api/web/Lists/GetByTitle('Documents')/RootFolder/Files/Add(url='list-upload.txt',overwrite=true)",
                "UPLOADED-VIA-LIST-ROOTFOLDER",
                Map.of("Content-Type", "text/plain; charset=utf-8", "Accept", "application/json"));
        assertEquals(200, listFileAdd.statusCode());
        assertEquals("list-upload.txt", new JsonObject(listFileAdd.body()).getString("Name"));

        HttpResponse<String> nlLibFiles = send("GET",
                "/_api/web/Lists/GetByTitle('Documenten')/RootFolder/Files",
                null, Map.of("Accept", "application/json"));
        assertEquals(200, nlLibFiles.statusCode());
        assertTrue(nlLibFiles.body().contains("list-upload.txt"));

        // 3. Push-down $filter extraction & FileNet SearchSQL generation (SQL-injection safe)
        ChildQueryHint hint = ODataFilterEvaluator.extractPushdownHint(
                "startswith(name,'O''Brien%_*') and file ne null and lastModifiedDateTime ge 2026-01-01T00:00:00Z",
                true, true, 100);
        assertFalse(hint.includeFolders());
        assertTrue(hint.includeDocuments());
        String docSql = FileNetDavRepository.buildPushdownDocumentSql("/Dossiers", hint, 100).toString();
        assertTrue(docSql.contains("This INFOLDER '/Dossiers'"));
        assertTrue(docSql.contains("DocumentTitle LIKE 'O''Brien%'"));
        assertTrue(docSql.contains("DateLastModified >= 20260101T000000Z"));

        // Conservative: OR filter never pushes down name prefix
        ChildQueryHint orHint = ODataFilterEvaluator.extractPushdownHint(
                "startswith(name,'A') or startswith(name,'B')", true, true, 100);
        assertEquals(null, orHint.namePrefix());

        // 4. OpenAPI 3.1.0 documents Graph $batch, $metadata, and SharePoint Lists + V8 Flyway migration exists
        HttpResponse<String> specRes = send("GET", "/api/v1/openapi.json", null, Map.of());
        assertEquals(200, specRes.statusCode());
        JsonObject paths = new JsonObject(specRes.body()).getJsonObject("paths");
        assertTrue(paths.containsKey("/graph/v1.0/$batch"));
        assertTrue(paths.containsKey("/graph/v1.0/$metadata"));
        assertTrue(paths.containsKey("/_api/web/Lists"));
        assertNotNull(getClass().getClassLoader().getResource("db/migration/V8__upload_sessions.sql"));
    }

    private HttpResponse<String> send(String method, String path, String body, Map<String, String> headers) throws Exception {
        HttpRequest.Builder req = HttpRequest.newBuilder(baseUri.resolve(path));
        if (body != null) {
            req.method(method, HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
        } else {
            req.method(method, HttpRequest.BodyPublishers.noBody());
        }
        headers.forEach(req::header);
        return http.send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
}
