package nl.ecm.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.filesystem.LocalFileSystemDavRepository;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.convention.ShortLivedPathAliasCache;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.visibility.FolderAttributeWritePolicy;
import nl.ecm.gateway.core.visibility.RootSmartFolderGuidePolicy;
import nl.ecm.gateway.core.visibility.WindowsDesktopIniPolicy;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies folder write policies across WebDAV (PROPPATCH / PUT / MKCOL / virtual _LEESMIJ_MAPREGELS.txt),
 * local filesystem {@code .ecm-folder.json} sync, and the {@code /wopi/ui} management endpoints.
 */
@QuarkusTest
class FolderWritePolicyTest {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository memoryRepo;

    @Inject
    LocalFileSystemDavRepository fileSystemRepo;

    @Inject
    FolderAttributeWritePolicy writePolicy;

    @Inject
    ShortLivedPathAliasCache aliasCache;

    private final HttpClient client = HttpClient.newHttpClient();

    @BeforeEach
    void reset() {
        memoryRepo.reset();
        memoryRepo.setReadOnly(false);
        aliasCache.clear();
    }

    @Test
    void webdavFolderPolicyBlocksFilesSubfoldersAndSynthesizesReadOnlyReadme() throws Exception {
        assertEquals(201, send("MKCOL", "/structuur", null).statusCode());

        String patchBody = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:propertyupdate xmlns:D="DAV:" xmlns:p="urn:ecm:folder:policy">
                  <D:set>
                    <D:prop>
                      <p:allowFiles>false</p:allowFiles>
                      <p:allowSubfolders>true</p:allowSubfolders>
                      <p:reason>Alleen zaakmappen toegestaan op dit niveau.</p:reason>
                    </D:prop>
                  </D:set>
                </D:propertyupdate>
                """;
        HttpResponse<String> patch = send("PROPPATCH", "/structuur", patchBody);
        assertEquals(207, patch.statusCode());
        assertTrue(patch.body().contains("200 OK"));

        // Creating a file inside /structuur is rejected with 403 + XML reason + X-ECM-Deny-Reason header
        HttpResponse<String> blockedPut = send("PUT", "/structuur/verboden.txt", "hello");
        assertEquals(403, blockedPut.statusCode());
        assertTrue(blockedPut.body().contains("folder-write-restricted"));
        assertTrue(blockedPut.body().contains("Alleen zaakmappen toegestaan op dit niveau."));
        assertTrue(blockedPut.headers().firstValue("X-ECM-Deny-Reason").orElse("")
                .contains("Alleen zaakmappen toegestaan"));

        // Creating a subfolder is still allowed
        assertEquals(201, send("MKCOL", "/structuur/Zaak-001", null).statusCode());

        // PROPFIND Depth:1 synthesizes self-describing read-only _INFO_Alleen_submappen_geen_bestanden.txt
        HttpResponse<String> propfind = send("PROPFIND", "/structuur", null, "Depth", "1");
        assertEquals(207, propfind.statusCode());
        assertTrue(propfind.body().contains(FolderAttributeWritePolicy.FILE_STRUCTURE_ONLY));
        assertTrue(propfind.body().contains("00000021")); // ARCHIVE | READONLY

        // GET _INFO_Alleen_submappen_geen_bestanden.txt returns readable explanation + separate folder & file conventions with examples
        HttpResponse<String> readme = send("GET", "/structuur/" + FolderAttributeWritePolicy.FILE_STRUCTURE_ONLY, null);
        assertEquals(200, readme.statusCode());
        assertTrue(readme.body().contains("NIET TOEGESTAAN"));
        assertTrue(readme.body().contains("Alleen zaakmappen toegestaan op dit niveau."));
        assertTrue(readme.body().contains("MAP-CONVENTIES IN DEZE MAP"));
        assertTrue(readme.body().contains("BESTAND-CONVENTIES IN DEZE MAP"));
        assertTrue(readme.body().contains("@pdf Facturen"));

        // Deleting or overwriting the virtual _INFO_ file is forbidden
        assertEquals(403, send("DELETE", "/structuur/" + FolderAttributeWritePolicy.FILE_STRUCTURE_ONLY, null).statusCode());
        assertEquals(403, send("PUT", "/structuur/" + FolderAttributeWritePolicy.FILE_STRUCTURE_ONLY, "hack").statusCode());
    }

    @Test
    void wopiUiEndpointsManagePolicyEnforceExtensionsAndRenderBadges() throws Exception {
        assertEquals(201, send("MKCOL", "/facturen", null).statusCode());

        JsonObject policyReq = new JsonObject()
                .put("path", "/facturen")
                .put("allowFiles", true)
                .put("allowSubfolders", false)
                .put("allowedExtensions", ".pdf, .docx")
                .put("reason", "Alleen PDF- en Word-facturen toegestaan.");

        HttpResponse<String> saveRes = send("POST", "/wopi/folder/policy?user=elwin", policyReq.encode(),
                "Content-Type", "application/json");
        assertEquals(200, saveRes.statusCode());
        assertTrue(new JsonObject(saveRes.body()).getBoolean("ok"));

        // Creating .txt fails with exact custom reason
        HttpResponse<String> badFile = send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/facturen").put("type", "file").put("name", "klad.txt").encode(),
                "Content-Type", "application/json");
        assertEquals(403, badFile.statusCode());
        assertTrue(new JsonObject(badFile.body()).getString("error").contains("Alleen PDF- en Word-facturen toegestaan."));

        // Creating subfolder fails because allowSubfolders=false
        HttpResponse<String> badSub = send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/facturen").put("type", "folder").put("name", "sub").encode(),
                "Content-Type", "application/json");
        assertEquals(403, badSub.statusCode());
        assertTrue(new JsonObject(badSub.body()).getString("error").contains("Submappen aanmaken is niet toegestaan"));

        // Creating .pdf succeeds
        HttpResponse<String> goodFile = send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/facturen").put("type", "file").put("name", "factuur-2026.pdf").encode(),
                "Content-Type", "application/json");
        assertEquals(201, goodFile.statusCode());
        assertTrue(new JsonObject(goodFile.body()).getBoolean("ok"));

        // /wopi/ui shows policy badges and management button
        HttpResponse<String> ui = send("GET", "/wopi/ui?folder=/facturen&user=elwin", null);
        assertEquals(200, ui.statusCode());
        assertTrue(ui.body().contains("Alleen .pdf, .docx"));
        assertTrue(ui.body().contains("Geen submappen"));
        assertTrue(ui.body().contains("Alleen PDF- en Word-facturen toegestaan."));
        assertTrue(ui.body().contains("Mapregels huidige map"));
    }

    @Test
    void localFileSystemSandboxReadsAndSyncsDotEcmFolderJson(@TempDir Path tempSandbox) throws Exception {
        fileSystemRepo.setRootDirOverride(tempSandbox);
        try {
            Path lockedDir = tempSandbox.resolve("Archief");
            Files.createDirectories(lockedDir);
            Files.writeString(lockedDir.resolve(".ecm-folder.json"), """
                    {
                      "allowFiles": false,
                      "allowSubfolders": false,
                      "reason": "Afgesloten dossier: archiefmap is gesloten."
                    }
                    """, StandardCharsets.UTF_8);

            FilteringDavRepository filtered = new FilteringDavRepository(fileSystemRepo, List.of(), List.of(writePolicy));
            GatewayPrincipal user = GatewayPrincipal.serviceAccount("tester");

            // .ecm-folder.json is hidden; _INFO_Alleen_lezen_archief.txt is synthesized
            List<DavNode> children = filtered.listChildren(user, DavPath.of("/Archief"));
            assertTrue(children.stream().noneMatch(n -> ".ecm-folder.json".equals(n.displayName())));
            assertTrue(children.stream().anyMatch(n -> FolderAttributeWritePolicy.FILE_ARCHIVE_READONLY.equals(n.displayName())));

            DavException blocked = assertThrows(DavException.class, () ->
                    filtered.putDocument(user, DavPath.of("/Archief/nieuw.txt"), null, 0, "text/plain", null));
            assertEquals(403, blocked.statusCode());
            assertTrue(blocked.getMessage().contains("Afgesloten dossier: archiefmap is gesloten."));

            // Updating policy via repository back to unrestricted removes .ecm-folder.json
            filtered.updateProperties(user, DavPath.of("/Archief"), FolderWritePolicy.UNRESTRICTED.toPropertyUpdates());
            assertFalse(Files.exists(lockedDir.resolve(".ecm-folder.json")));
            List<DavNode> afterReset = filtered.listChildren(user, DavPath.of("/Archief"));
            assertTrue(afterReset.isEmpty());
        } finally {
            fileSystemRepo.setRootDirOverride(null);
        }
    }

    @Test
    void windowsExplorerMoveWithSmartPrefixStripsPrefixResolvesAliasAndEnforcesPolicy() throws Exception {
        // Simulate Windows Explorer: MKCOL "Nieuwe map" -> MOVE to "@structuur Klantdossiers"
        assertEquals(201, send("MKCOL", "/Nieuwe%20map", null).statusCode());
        HttpResponse<String> moveRes = send("MOVE", "/Nieuwe%20map", null,
                "Destination", baseUri.resolve("/@structuur%20Klantdossiers").toString(),
                "Overwrite", "T");
        assertEquals(201, moveRes.statusCode());

        // Immediate Windows MiniRedir follow-up PROPFIND on raw prefixed URL succeeds (no 404 popup!)
        HttpResponse<String> aliasPropfind = send("PROPFIND", "/@structuur%20Klantdossiers", null, "Depth", "0");
        assertEquals(207, aliasPropfind.statusCode());
        assertTrue(aliasPropfind.body().contains("Klantdossiers"));
        assertTrue(aliasPropfind.body().contains("<D:displayname>@structuur Klantdossiers</D:displayname>"));

        // Root listing shows clean stripped name "/Klantdossiers/" and root cheat sheet
        HttpResponse<String> rootList = send("PROPFIND", "/", null, "Depth", "1");
        assertEquals(207, rootList.statusCode());
        assertTrue(rootList.body().contains("/Klantdossiers/"));
        assertTrue(rootList.body().contains(RootSmartFolderGuidePolicy.ROOT_GUIDE_NAME));
        assertFalse(rootList.body().contains("structuur%20Klantdossiers"));

        // Loose file in /Klantdossiers is blocked; subfolder succeeds
        HttpResponse<String> blockedFile = send("PUT", "/Klantdossiers/los.txt", "data");
        assertEquals(403, blockedFile.statusCode());
        assertTrue(blockedFile.body().contains("Structuurmap"));
        assertEquals(201, send("MKCOL", "/Klantdossiers/Submap", null).statusCode());

        // Root cheat sheet is readable, separates folder & file conventions with examples, and is protected
        HttpResponse<String> guide = send("GET", "/" + RootSmartFolderGuidePolicy.ROOT_GUIDE_NAME, null);
        assertEquals(200, guide.statusCode());
        assertTrue(guide.body().contains("WINDOWS VERKENNER NAAMREGELS"));
        assertTrue(guide.body().contains("MAP-CONVENTIES"));
        assertTrue(guide.body().contains("BESTAND-CONVENTIES"));
        assertTrue(guide.body().contains("@structuur Klantdossiers"));
        assertTrue(guide.body().contains("@vertrouwelijk Contract.pdf"));
        assertTrue(guide.body().contains("SHAREPOINT ONLINE"));
        assertEquals(403, send("DELETE", "/" + RootSmartFolderGuidePolicy.ROOT_GUIDE_NAME, null).statusCode());
    }

    @Test
    void windowsRulesRejectColonsAndSeparateFileConventionsWorkWithInheritance() throws Exception {
        // Colon ':' is strictly rejected per Windows Explorer rules with helpful '@' hint
        HttpResponse<String> badColon = send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/").put("type", "folder").put("name", "structuur:Afdeling").encode(),
                "Content-Type", "application/json");
        assertEquals(400, badColon.statusCode());
        assertTrue(new JsonObject(badColon.body()).getString("error").contains("':'"));
        assertTrue(new JsonObject(badColon.body()).getString("error").contains("@structuur"));

        // Reserved Windows name and trailing dot are also rejected
        assertEquals(400, send("PUT", "/CON.txt", "blocked").statusCode());
        assertEquals(400, send("MKCOL", "/invalid.", null).statusCode());

        // Zaak folder "@zaak=Z-2026-0042 Janssen" strips prefix to "Janssen" and sets ZaakNummer
        HttpResponse<String> zaakRes = send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/").put("type", "folder").put("name", "@zaak=Z-2026-0042 Janssen").encode(),
                "Content-Type", "application/json");
        assertEquals(201, zaakRes.statusCode());
        assertEquals("Janssen", new JsonObject(zaakRes.body()).getString("name"));

        // Separate file convention "@vertrouwelijk Contract.pdf" strips prefix, sets Vertrouwelijkheid, AND inherits ZaakNummer
        HttpResponse<String> fileRes = send("POST", "/wopi/folder/create?user=elwin",
                new JsonObject().put("folder", "/Janssen").put("type", "file").put("name", "@vertrouwelijk Contract.pdf").encode(),
                "Content-Type", "application/json");
        assertEquals(201, fileRes.statusCode());
        assertEquals("Contract.pdf", new JsonObject(fileRes.body()).getString("name"));

        HttpResponse<String> docProps = send("PROPFIND", "/Janssen/Contract.pdf", null, "Depth", "0");
        assertEquals(207, docProps.statusCode());
        assertTrue(docProps.body().contains("Z-2026-0042"));
        assertTrue(docProps.body().contains("Vertrouwelijk"));

        // Windows Explorer file rename flow: PUT Nieuw.txt -> MOVE to "@definitief Memo.txt"
        assertEquals(201, send("PUT", "/Janssen/Nieuw.txt", "body").statusCode());
        HttpResponse<String> fileMove = send("MOVE", "/Janssen/Nieuw.txt", null,
                "Destination", baseUri.resolve("/Janssen/@definitief%20Memo.txt").toString(),
                "Overwrite", "T");
        assertEquals(201, fileMove.statusCode());
        assertEquals(207, send("PROPFIND", "/Janssen/@definitief%20Memo.txt", null, "Depth", "0").statusCode());
        HttpResponse<String> memoProps = send("PROPFIND", "/Janssen/Memo.txt", null, "Depth", "0");
        assertEquals(207, memoProps.statusCode());
        assertTrue(memoProps.body().contains("Definitief"));

        // /wopi/ui displays both inherited and file-convention metadata badges
        HttpResponse<String> ui = send("GET", "/wopi/ui?folder=/Janssen&user=elwin", null);
        assertEquals(200, ui.statusCode());
        assertTrue(ui.body().contains("ZaakNummer: Z-2026-0042"));
        assertTrue(ui.body().contains("Vertrouwelijkheid: Vertrouwelijk"));
        assertTrue(ui.body().contains("DocumentStatus: Definitief"));
    }

    @Test
    void typedFoldersExposeWin32ReadOnlyBitAndStealthUtf16DesktopIniWithIconAndInfoTip() throws Exception {
        // Normal folder -> 00000010 and no desktop.ini
        assertEquals(201, send("MKCOL", "/gewoon", null).statusCode());
        HttpResponse<String> normalProps = send("PROPFIND", "/gewoon", null, "Depth", "0");
        assertTrue(normalProps.body().contains("<Z:Win32FileAttributes>00000010</Z:Win32FileAttributes>"));
        assertEquals(404, send("PROPFIND", "/gewoon/desktop.ini", null, "Depth", "0").statusCode());

        // @archief 2025 -> 00000011 on folder + stealth desktop.ini (00000026, padlock icon, Dutch InfoTip)
        assertEquals(201, send("MKCOL", "/@archief%202025", null).statusCode());
        HttpResponse<String> archiveProps = send("PROPFIND", "/2025", null, "Depth", "0");
        assertEquals(207, archiveProps.statusCode());
        assertTrue(archiveProps.body().contains("<Z:Win32FileAttributes>00000011</Z:Win32FileAttributes>"));

        // Depth: 1 does not clutter user listing with desktop.ini; shows self-describing _INFO_Alleen_lezen_archief.txt
        HttpResponse<String> archiveList = send("PROPFIND", "/2025", null, "Depth", "1");
        assertFalse(archiveList.body().contains("desktop.ini"));
        assertTrue(archiveList.body().contains(FolderAttributeWritePolicy.FILE_ARCHIVE_READONLY));

        // Direct PROPFIND + GET on /2025/desktop.ini returns HIDDEN|SYSTEM (00000026) and UTF-16LE BOM content
        HttpResponse<String> iniProps = send("PROPFIND", "/2025/desktop.ini", null, "Depth", "0");
        assertEquals(207, iniProps.statusCode());
        assertTrue(iniProps.body().contains("<Z:Win32FileAttributes>00000026</Z:Win32FileAttributes>"));

        HttpResponse<byte[]> iniBytesRes = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/2025/desktop.ini")).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, iniBytesRes.statusCode());
        byte[] raw = iniBytesRes.body();
        assertEquals((byte) 0xFF, raw[0]);
        assertEquals((byte) 0xFE, raw[1]);
        String decoded = new String(raw, 2, raw.length - 2, StandardCharsets.UTF_16LE);
        assertTrue(decoded.contains("[.ShellClassInfo]"));
        assertTrue(decoded.contains("IconResource=" + WindowsDesktopIniPolicy.ICON_ARCHIVE_LOCKED));
        assertTrue(decoded.contains("InfoTip=Archiefmap"));

        // @zaak=Z-2026-0042 Janssen -> gold star icon + Zaakmap InfoTip + _INFO_Zaak_Z-2026-0042.txt
        assertEquals(201, send("MKCOL", "/@zaak=Z-2026-0042%20Janssen", null).statusCode());
        HttpResponse<String> zaakList = send("PROPFIND", "/Janssen", null, "Depth", "1");
        assertTrue(zaakList.body().contains("_INFO_Zaak_Z-2026-0042.txt"));
        HttpResponse<byte[]> zaakIniRes = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/Janssen/desktop.ini")).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, zaakIniRes.statusCode());
        byte[] zRaw = zaakIniRes.body();
        String zDecoded = new String(zRaw, 2, zRaw.length - 2, StandardCharsets.UTF_16LE);
        assertTrue(zDecoded.contains("IconResource=" + WindowsDesktopIniPolicy.ICON_CASE_STAR));
        assertTrue(zDecoded.contains("InfoTip=Zaakmap Z-2026-0042"));
    }

    @Test
    void dossierTemplatePrefixCreatesFullThreeSubfolderStructureWithPoliciesIconsAndInheritedCaseNumber() throws Exception {
        // Simulate Windows Explorer: MKCOL "Nieuwe map" -> MOVE to "@dossier=Z-2026-0050 Bakker"
        assertEquals(201, send("MKCOL", "/Nieuwe%20map", null).statusCode());
        HttpResponse<String> moveRes = send("MOVE", "/Nieuwe%20map", null,
                "Destination", baseUri.resolve("/@dossier=Z-2026-0050%20Bakker").toString(),
                "Overwrite", "T");
        assertEquals(201, moveRes.statusCode());

        // Root dossier folder has ZaakNummer + 3 standard template subfolders
        HttpResponse<String> dossierList = send("PROPFIND", "/Bakker", null, "Depth", "1");
        assertEquals(207, dossierList.statusCode());
        assertTrue(dossierList.body().contains("/Bakker/01-Werkdocumenten/"));
        assertTrue(dossierList.body().contains("/Bakker/02-Facturen/"));
        assertTrue(dossierList.body().contains("/Bakker/03-Definitief/"));
        assertTrue(dossierList.body().contains("_INFO_Zaak_Z-2026-0050.txt"));

        // 01-Werkdocumenten allows .docx, blocks .txt, and inherits ZaakNummer=Z-2026-0050
        assertEquals(403, send("PUT", "/Bakker/01-Werkdocumenten/klad.txt", "nope").statusCode());
        assertEquals(201, send("PUT", "/Bakker/01-Werkdocumenten/notitie.docx", "doc-bytes").statusCode());
        assertTrue(send("PROPFIND", "/Bakker/01-Werkdocumenten/notitie.docx", null, "Depth", "0")
                .body().contains("Z-2026-0050"));

        // 02-Facturen allows .pdf and blocks .docx
        assertEquals(403, send("PUT", "/Bakker/02-Facturen/fout.docx", "nope").statusCode());
        assertEquals(201, send("PUT", "/Bakker/02-Facturen/factuur.pdf", "pdf-bytes").statusCode());

        // 03-Definitief is read-only archive (blocks files & subfolders) and serves padlock desktop.ini
        assertEquals(403, send("PUT", "/Bakker/03-Definitief/vast.pdf", "nope").statusCode());
        assertEquals(403, send("MKCOL", "/Bakker/03-Definitief/sub", null).statusCode());
        HttpResponse<byte[]> lockIni = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/Bakker/03-Definitief/desktop.ini")).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, lockIni.statusCode());
        String lockDecoded = new String(lockIni.body(), 2, lockIni.body().length - 2, StandardCharsets.UTF_16LE);
        assertTrue(lockDecoded.contains("IconResource=" + WindowsDesktopIniPolicy.ICON_ARCHIVE_LOCKED));
    }

    @Test
    void stalePrefixedFolderPathAllowsNoOpGhostDeleteWhilePreservingCanonicalFolder() throws Exception {
        // 1. Before /Facturen exists, PROPFIND /@pdf%20Facturen must still return 404 (so Explorer can create it)
        assertEquals(404, send("PROPFIND", "/%40pdf%20Facturen", null, "Depth", "0").statusCode());

        // 2. Create via Windows Explorer rename flow -> stripped to /Facturen
        assertEquals(201, send("MKCOL", "/Nieuwe%20map", null).statusCode());
        assertEquals(201, send("MOVE", "/Nieuwe%20map", null,
                "Destination", baseUri.resolve("/%40pdf%20Facturen").toString(),
                "Overwrite", "T").statusCode());

        // 3. Within the short active alias window, PROPFIND Depth:1 and PUT work transparently on the prefixed path
        HttpResponse<String> activeOne = send("PROPFIND", "/%40pdf%20Facturen", null, "Depth", "1");
        assertEquals(207, activeOne.statusCode());
        assertTrue(activeOne.body().contains("/%40pdf%20Facturen/" + FolderAttributeWritePolicy.FILE_PDF_ONLY));
        assertEquals(403, send("PUT", "/%40pdf%20Facturen/fout.txt", "no").statusCode());
        assertEquals(201, send("PUT", "/%40pdf%20Facturen/rekening.pdf", "%PDF-1.7").statusCode());
        assertEquals(200, send("GET", "/Facturen/rekening.pdf", null).statusCode());

        // 4. Simulate expired alias cache / stale Windows Explorer ghost entry "@pdf Facturen"
        aliasCache.clear();

        // PROPFIND Depth:0 succeeds as a normal writable folder (00000010, no READONLY bit) so Explorer
        // does not get stuck in a PROPPATCH loop / "Administrator permissions required" prompt on DELETE
        HttpResponse<String> staleZero = send("PROPFIND", "/%40pdf%20Facturen", null, "Depth", "0");
        assertEquals(207, staleZero.statusCode());
        assertTrue(staleZero.body().contains("/%40pdf%20Facturen/"));
        assertTrue(staleZero.body().contains("<Z:Win32FileAttributes>00000010</Z:Win32FileAttributes>"));
        HttpResponse<byte[]> staleIniGet = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/%40pdf%20Facturen/desktop.ini")).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray()
        );
        assertEquals(200, staleIniGet.statusCode());
        String iniText = new String(staleIniGet.body(), 2, staleIniGet.body().length - 2, StandardCharsets.UTF_16LE);
        assertTrue(iniText.contains("IconResource=" + WindowsDesktopIniPolicy.ICON_PDF_ONLY));

        // 5. PROPFIND Depth:1 on the stale ghost folder reports empty (no read-only _INFO_ file and no real PDFs)
        HttpResponse<String> staleOne = send("PROPFIND", "/%40pdf%20Facturen", null, "Depth", "1");
        assertEquals(207, staleOne.statusCode());
        assertFalse(staleOne.body().contains(FolderAttributeWritePolicy.FILE_PDF_ONLY));
        assertFalse(staleOne.body().contains("rekening.pdf"));

        // 6. Even if Windows Explorer cached _INFO_ in RAM and tries PROPPATCH (strip READONLY) + DELETE on it,
        // both succeed as safe no-ops on the ghost path — while the real /Facturen/_INFO_ stays protected (403)
        String clearRo = """
                <?xml version="1.0" encoding="utf-8"?>
                <D:propertyupdate xmlns:D="DAV:" xmlns:Z="urn:schemas-microsoft-com:">
                  <D:set><D:prop><Z:Win32FileAttributes>00000020</Z:Win32FileAttributes></D:prop></D:set>
                </D:propertyupdate>
                """;
        assertEquals(207, send("PROPPATCH", "/%40pdf%20Facturen/" + FolderAttributeWritePolicy.FILE_PDF_ONLY, clearRo).statusCode());
        assertEquals(204, send("DELETE", "/%40pdf%20Facturen/" + FolderAttributeWritePolicy.FILE_PDF_ONLY, null).statusCode());
        assertEquals(403, send("PROPPATCH", "/Facturen/" + FolderAttributeWritePolicy.FILE_PDF_ONLY, clearRo).statusCode());
        assertEquals(403, send("DELETE", "/Facturen/" + FolderAttributeWritePolicy.FILE_PDF_ONLY, null).statusCode());

        // 7. DELETE on the ghost folder "/@pdf Facturen" returns 204 No Content as a no-op AND leaves
        // the real backend folder /Facturen and /Facturen/rekening.pdf completely untouched!
        assertEquals(204, send("DELETE", "/%40pdf%20Facturen", null).statusCode());
        assertEquals(207, send("PROPFIND", "/Facturen", null, "Depth", "0").statusCode());
        assertEquals(200, send("GET", "/Facturen/rekening.pdf", null).statusCode());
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
