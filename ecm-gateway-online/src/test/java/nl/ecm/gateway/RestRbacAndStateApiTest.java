package nl.ecm.gateway;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import javax.security.auth.Subject;

import com.filenet.api.authentication.OpenTokenCredentials;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.filenet.FileNetExecutionBridge;
import nl.ecm.gateway.backend.filenet.FileNetSearchAdapter;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.rbac.AclAssignment;
import nl.ecm.gateway.core.rbac.EcmCapability;
import nl.ecm.gateway.core.rbac.EffectivePermissionEvaluator;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.rbac.NodeAcl;
import nl.ecm.gateway.core.search.DocumentTextExtractor;
import nl.ecm.gateway.core.state.FileSystemAppStateStore;
import nl.ecm.gateway.core.state.PostgresAppStateStore;
import nl.ecm.gateway.security.ContentDownloadRateLimiter;
import nl.ecm.gateway.security.RateLimitAndAbuseFilter;
import nl.ecm.gateway.security.SecurityAlertEmitter;
import nl.ecm.gateway.security.WebDavRbacEnforcer;
import nl.ecm.gateway.security.oidc.KeycloakOidcClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end verification of:
 * <ul>
 *   <li>REST/JSON + OpenAPI v1 Content &amp; Admin API ({@code /api/v1/*})</li>
 *   <li>Configurable RBAC Role Catalog &amp; 23 atomic capabilities across 5 groups</li>
 *   <li>Separation of Duties (Admin/Tech zero content, Functional Admin folders-only, Zien vs Inzien vs Bewerken)</li>
 *   <li>Top-down ACL inheritance, explicit inheritance break, DENY-wins precedence, and Simulator</li>
 *   <li>Decoupled AppStateStore (Filesystem backend + PostgreSQL schema verification) for favorites &amp; subscriptions</li>
 *   <li>Passwordless FileNet CPE {@code OpenTokenCredentials} Subject creation</li>
 * </ul>
 */
@QuarkusTest
class RestRbacAndStateApiTest {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository memoryRepo;

    @Inject
    FileSystemAppStateStore fsStateStore;

    @Inject
    EffectivePermissionEvaluator evaluator;

    @Inject
    WebDavRbacEnforcer webDavRbacEnforcer;

    @Inject
    FileNetExecutionBridge fileNetBridge;

    @Inject
    RateLimitAndAbuseFilter rateLimitFilter;

    @Inject
    ContentDownloadRateLimiter contentDownloadRateLimiter;

    @Inject
    SecurityAlertEmitter alertEmitter;

    @Inject
    KeycloakOidcClient oidcClient;

    @TempDir
    Path tempStateDir;

    private final HttpClient client = HttpClient.newHttpClient();

    @BeforeEach
    void setup() {
        memoryRepo.reset();
        memoryRepo.setReadOnly(false);
        fsStateStore.setRootDirOverride(tempStateDir);
        fsStateStore.resetDefaultRoles();
        webDavRbacEnforcer.setEnforceOverride(null);
    }

    @AfterEach
    void cleanup() {
        webDavRbacEnforcer.setEnforceOverride(null);
        fsStateStore.setRootDirOverride(null);
        rateLimitFilter.resetForTest();
        contentDownloadRateLimiter.resetForTest();
        alertEmitter.resetForTest();
    }

    @Test
    void openApiInfoCapabilitiesAndConfigurableRoleCatalogWorkWithoutCodeRelease() throws Exception {
        HttpResponse<String> specRes = send("GET", "/api/v1/openapi.json", null, null);
        assertEquals(200, specRes.statusCode());
        JsonObject spec = new JsonObject(specRes.body());
        assertEquals("3.0.3", spec.getString("openapi"));
        assertTrue(spec.getJsonObject("paths").containsKey("/api/v1/acl/simulate"));

        HttpResponse<String> infoRes = send("GET", "/api/v1/info", null, "elwin");
        assertEquals(200, infoRes.statusCode());
        JsonObject info = new JsonObject(infoRes.body());
        assertEquals("filesystem", info.getString("stateBackend"));
        assertEquals("elwin", info.getJsonObject("principal").getString("userId"));

        HttpResponse<String> capsRes = send("GET", "/api/v1/capabilities", null, "elwin");
        assertEquals(200, capsRes.statusCode());
        JsonObject caps = new JsonObject(capsRes.body());
        assertEquals(EcmCapability.values().length, caps.getInteger("totalCapabilities"));
        assertEquals(5, caps.getJsonArray("groups").size());

        // Rename a role label, symbol, and color at runtime without touching code
        HttpResponse<String> rolesRes = send("GET", "/api/v1/roles", null, "elwin");
        assertEquals(200, rolesRes.statusCode());
        assertEquals(8, new JsonObject(rolesRes.body()).getJsonArray("roles").size());

        JsonObject renamed = new JsonObject()
                .put("roleId", "case_manager")
                .put("label", "Zaakcoördinator 2026")
                .put("shortCode", "COÖRD")
                .put("symbol", "🧭")
                .put("color", "#0f766e")
                .put("description", "Hernoemde business-rol via configuratie")
                .put("capabilities", new JsonObject()
                        .put("NODE_VIEW_META", "BOTH")
                        .put("CONTENT_READ", "DOCUMENT_ONLY")
                        .put("DOC_REDACT", "DOCUMENT_ONLY"));
        HttpResponse<String> saveRole = send("PUT", "/api/v1/roles/case_manager", renamed.encode(), "elwin");
        assertEquals(200, saveRole.statusCode());
        assertEquals("Zaakcoördinator 2026", new JsonObject(saveRole.body()).getJsonObject("role").getString("label"));
        assertEquals("🧭", new JsonObject(saveRole.body()).getJsonObject("role").getString("symbol"));

        // Reset restores the default 8 Separation-of-Duties roles
        assertEquals(200, send("POST", "/api/v1/roles/reset", "{}", "elwin").statusCode());
        HttpResponse<String> afterReset = send("GET", "/api/v1/roles", null, "elwin");
        assertTrue(afterReset.body().contains("Dossierregisseur"));
    }

    @Test
    void separationOfDutiesInheritanceExplicitDenyAndSimulatorWorkEndToEnd() throws Exception {
        // Create folder hierarchy via REST/JSON API
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/").put("name", "Dossiers").encode(), "elwin").statusCode());
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/Dossiers").put("name", "Geheim").encode(), "elwin").statusCode());
        assertEquals(201, send("PUT", "/api/v1/nodes/content?path=/Dossiers/Geheim/nota.pdf", "%PDF-1.7", "elwin").statusCode());

        // Assign Separation-of-Duties roles at /Dossiers
        JsonObject rootAcl = new JsonObject()
                .put("path", "/Dossiers")
                .put("inheritFromParent", false)
                .put("localAssignments", new JsonArray()
                        .add(new JsonObject()
                                .put("grantee", "CN=GRP_PlatformAdmins,OU=Groups,O=ISVD")
                                .put("granteeType", "GROUP")
                                .put("roleId", "administrator"))
                        .add(new JsonObject()
                                .put("grantee", "CN=GRP_FunctioneelBeheer,OU=Groups,O=ISVD")
                                .put("granteeType", "GROUP")
                                .put("roleId", "functional_admin"))
                        .add(new JsonObject()
                                .put("grantee", "CN=GRP_KCC_Frontoffice,OU=Groups,O=ISVD")
                                .put("granteeType", "GROUP")
                                .put("roleId", "viewer_meta"))
                        .add(new JsonObject()
                                .put("grantee", "CN=FN_Readers,OU=Groups,O=ISVD")
                                .put("granteeType", "GROUP")
                                .put("roleId", "reader")
                                .put("explicitDeny", new JsonArray().add("CONTENT_DOWNLOAD")))
                        .add(new JsonObject()
                                .put("grantee", "CN=FN_Editors,OU=Groups,O=ISVD")
                                .put("granteeType", "GROUP")
                                .put("roleId", "editor")));
        assertEquals(200, send("PUT", "/api/v1/acl?path=/Dossiers", rootAcl.encode(), "elwin").statusCode());

        // 1. Administrator has ZERO folder or document capabilities on /Dossiers/Geheim (inherited)
        JsonObject simAdmin = simulate("/Dossiers/Geheim", "admin", "CN=GRP_PlatformAdmins,OU=Groups,O=ISVD");
        assertTrue(simAdmin.getJsonArray("folderCapabilities").isEmpty());
        assertTrue(simAdmin.getJsonArray("documentCapabilities").isEmpty());

        // 2. Functional Admin has folder ACL & structure capabilities, ZERO document content read
        JsonObject simFunc = simulate("/Dossiers/Geheim", "funcbeheer", "CN=GRP_FunctioneelBeheer,OU=Groups,O=ISVD");
        assertTrue(simFunc.getJsonArray("folderCapabilities").contains("ACL_MANAGE"));
        assertFalse(simFunc.getJsonArray("documentCapabilities").contains("CONTENT_READ"));

        // 3. KCC "Zien" user sees metadata (NODE_VIEW_META) but cannot open content (CONTENT_READ)
        JsonObject simZien = simulate("/Dossiers/Geheim/nota.pdf", "zoeker", "CN=GRP_KCC_Frontoffice,OU=Groups,O=ISVD");
        assertTrue(simZien.getJsonArray("documentCapabilities").contains("NODE_VIEW_META"));
        assertFalse(simZien.getJsonArray("documentCapabilities").contains("CONTENT_READ"));

        // 4. Reader with explicit DENY CONTENT_DOWNLOAD can read content, cannot download
        JsonObject simLezer = simulate("/Dossiers/Geheim/nota.pdf", "lezer", "CN=FN_Readers,OU=Groups,O=ISVD");
        assertTrue(simLezer.getJsonArray("documentCapabilities").contains("CONTENT_READ"));
        assertFalse(simLezer.getJsonArray("documentCapabilities").contains("CONTENT_DOWNLOAD"));
        assertTrue(simLezer.getJsonArray("deniedCapabilities").contains("CONTENT_DOWNLOAD"));

        // 5. Break inheritance on /Dossiers/Geheim (only compliance_officer allowed)
        JsonObject breakAcl = new JsonObject()
                .put("path", "/Dossiers/Geheim")
                .put("inheritFromParent", false)
                .put("localAssignments", new JsonArray()
                        .add(new JsonObject()
                                .put("grantee", "CN=GRP_Compliance,OU=Groups,O=ISVD")
                                .put("granteeType", "GROUP")
                                .put("roleId", "compliance_officer")));
        assertEquals(200, send("PUT", "/api/v1/acl?path=/Dossiers/Geheim", breakAcl.encode(), "elwin").statusCode());

        // Editor no longer inherits access on /Dossiers/Geheim after inheritance break
        JsonObject simEditorAfterBreak = simulate("/Dossiers/Geheim/nota.pdf", "elwin", "CN=FN_Editors,OU=Groups,O=ISVD");
        assertTrue(simEditorAfterBreak.getJsonArray("matchedRoleIds").isEmpty());

        // Compliance officer gets Legal Hold & Retention & Audit without regular edit/checkout
        JsonObject simComp = simulate("/Dossiers/Geheim/nota.pdf", "compliance", "CN=GRP_Compliance,OU=Groups,O=ISVD");
        assertTrue(simComp.getJsonArray("documentCapabilities").contains("LEGAL_HOLD_MANAGE"));
        assertTrue(simComp.getJsonArray("documentCapabilities").contains("AUDIT_READ"));
        assertFalse(simComp.getJsonArray("documentCapabilities").contains("DOC_CHECKOUT_CHECKIN"));

        // 6. Folder tree endpoint reflects role badges & inheritance break
        HttpResponse<String> treeRes = send("GET", "/api/v1/nodes/tree?path=/", null, "elwin");
        assertEquals(200, treeRes.statusCode());
        assertTrue(treeRes.body().contains("compliance_officer"));
    }

    @Test
    void webDavRbacEnforcerDistinguishesZienVsInzienVsBewerken() {
        GatewayPrincipal editor = GatewayPrincipal.devPersona("elwin", "Elwin", Set.of(), Set.of("CN=FN_Editors,OU=Groups,O=ISVD"));
        GatewayPrincipal viewer = GatewayPrincipal.devPersona("zoeker", "Zoeker", Set.of(), Set.of("CN=GRP_KCC_Frontoffice,OU=Groups,O=ISVD"));
        GatewayPrincipal admin = GatewayPrincipal.devPersona("admin", "Admin", Set.of(), Set.of("CN=GRP_PlatformAdmins,OU=Groups,O=ISVD"));

        fsStateStore.saveNodeAcl(new nl.ecm.gateway.core.rbac.NodeAcl(
                DavPath.of("/Zaken"),
                false,
                java.util.List.of(
                        new nl.ecm.gateway.core.rbac.AclAssignment(
                                "CN=GRP_KCC_Frontoffice,OU=Groups,O=ISVD",
                                nl.ecm.gateway.core.rbac.AclAssignment.GranteeType.GROUP,
                                "viewer_meta", Set.of(), Set.of(), null, null),
                        new nl.ecm.gateway.core.rbac.AclAssignment(
                                "CN=FN_Editors,OU=Groups,O=ISVD",
                                nl.ecm.gateway.core.rbac.AclAssignment.GranteeType.GROUP,
                                "editor", Set.of(), Set.of(), null, null),
                        new nl.ecm.gateway.core.rbac.AclAssignment(
                                "CN=GRP_PlatformAdmins,OU=Groups,O=ISVD",
                                nl.ecm.gateway.core.rbac.AclAssignment.GranteeType.GROUP,
                                "administrator", Set.of(), Set.of(), null, null)
                ),
                java.time.Instant.now(),
                "tester"
        ));

        EffectivePermissions viewerPerms = evaluator.evaluate(viewer, DavPath.of("/Zaken/brief.docx"));
        assertTrue(viewerPerms.allows(EcmCapability.NODE_VIEW_META, false));
        assertFalse(viewerPerms.allows(EcmCapability.CONTENT_READ, false));

        EffectivePermissions editorPerms = evaluator.evaluate(editor, DavPath.of("/Zaken/brief.docx"));
        assertTrue(editorPerms.allows(EcmCapability.CONTENT_READ, false));
        assertTrue(editorPerms.allows(EcmCapability.DOC_CHECKOUT_CHECKIN, false));

        EffectivePermissions adminPerms = evaluator.evaluate(admin, DavPath.of("/Zaken/brief.docx"));
        assertFalse(adminPerms.allows(EcmCapability.NODE_VIEW_META, false));
        assertFalse(adminPerms.allows(EcmCapability.CONTENT_READ, false));
    }

    @Test
    void favoritesAndSubscriptionsPersistInAppStateStoreAndFilterDeletedNodes() throws Exception {
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/").put("name", "ProjectA").encode(), "elwin").statusCode());

        assertEquals(201, send("POST", "/api/v1/favorites",
                new JsonObject().put("path", "/ProjectA").put("label", "Mijn Project A").encode(), "elwin").statusCode());
        assertEquals(201, send("POST", "/api/v1/subscriptions",
                new JsonObject().put("path", "/ProjectA")
                        .put("eventTypes", new JsonArray().add("CREATED").add("VERSIONED")).encode(), "elwin").statusCode());

        HttpResponse<String> favs = send("GET", "/api/v1/favorites", null, "elwin");
        assertEquals(200, favs.statusCode());
        assertEquals(1, new JsonObject(favs.body()).getJsonArray("favorites").size());

        // Different user sees zero of elwin's favorites (isolated per user)
        HttpResponse<String> otherFavs = send("GET", "/api/v1/favorites", null, "lezer");
        assertEquals(0, new JsonObject(otherFavs.body()).getJsonArray("favorites").size());

        // Deleting the ECM folder automatically hides stale favorites
        assertEquals(200, send("DELETE", "/api/v1/nodes?path=/ProjectA", null, "elwin").statusCode());
        HttpResponse<String> favsAfterDelete = send("GET", "/api/v1/favorites", null, "elwin");
        assertEquals(0, new JsonObject(favsAfterDelete.body()).getJsonArray("favorites").size());

        // Subscriptions CRUD
        HttpResponse<String> subs = send("GET", "/api/v1/subscriptions", null, "elwin");
        assertEquals(1, new JsonObject(subs.body()).getJsonArray("subscriptions").size());
        assertEquals(200, send("DELETE", "/api/v1/subscriptions?path=/ProjectA", null, "elwin").statusCode());
        assertEquals(0, new JsonObject(send("GET", "/api/v1/subscriptions", null, "elwin").body())
                .getJsonArray("subscriptions").size());
    }

    @Test
    void passwordlessOidcTokenBuildsFileNetOpenTokenSubjectAndPostgresDdlIsComplete() {
        GatewayPrincipal oidcUser = GatewayPrincipal.oidc(
                "elwin", "Elwin", Set.of("fnp8-editor"), Set.of("CN=FN_Editors,OU=Groups,O=ISVD"), "eyJhbGciOiJSUzI1NiJ9.payload.sig"
        );
        assertTrue(fileNetBridge.shouldPropagateOidcToken(oidcUser));
        Subject subject = fileNetBridge.createOidcTokenSubject(oidcUser);
        Set<OpenTokenCredentials> creds = subject.getPrivateCredentials(OpenTokenCredentials.class);
        assertEquals(1, creds.size());
        OpenTokenCredentials tokenCreds = creds.iterator().next();
        assertEquals("elwin", tokenCreds.getUsername());
        assertEquals("eyJhbGciOiJSUzI1NiJ9.payload.sig", tokenCreds.getToken());

        // Verify PostgreSQL AppStateStore schema covers all 4 tables & user indexes
        assertTrue(PostgresAppStateStore.DDL_SCHEMA.contains("ecm_roles"));
        assertTrue(PostgresAppStateStore.DDL_SCHEMA.contains("ecm_node_acls"));
        assertTrue(PostgresAppStateStore.DDL_SCHEMA.contains("ecm_user_favorites"));
        assertTrue(PostgresAppStateStore.DDL_SCHEMA.contains("ecm_user_subscriptions"));
        assertTrue(PostgresAppStateStore.DDL_SCHEMA.contains("idx_ecm_fav_user"));
    }

    @Test
    void serverSideSearchFindsDeepNeedleInSingleCallAndSanitizesFileNetSql() throws Exception {
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/").put("name", "Archief").encode(), "elwin").statusCode());
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/Archief").put("name", "03-Juridisch").encode(), "elwin").statusCode());
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/Archief/03-Juridisch").put("name", "Zaak-012").encode(), "elwin").statusCode());
        assertEquals(201, send("PUT", "/api/v1/nodes/content?path=/Archief/03-Juridisch/Zaak-012/Geheim-Contract-Needle.pdf",
                "%PDF-1.7", "elwin").statusCode());

        HttpResponse<String> res = send("GET", "/api/v1/search?q=Needle", null, "elwin");
        assertEquals(200, res.statusCode());
        JsonObject json = new JsonObject(res.body());
        assertEquals("gateway-tree-scan", json.getString("engine"));
        assertEquals(1, json.getInteger("totalHits"));
        assertEquals("/Archief/03-Juridisch/Zaak-012/Geheim-Contract-Needle.pdf",
                json.getJsonArray("hits").getJsonObject(0).getString("path"));

        // Verify FileNet SearchSQL escaping prevents SQL injection and LIKE wildcard abuse
        String safe = FileNetSearchAdapter.sanitizeLikeLiteral("O'Reilly%_*");
        assertEquals("O''Reilly", safe);
        String sqlText = FileNetSearchAdapter.buildDocumentSearchSql(safe, "/Archief", 50).toString();
        assertTrue(sqlText.contains("DocumentTitle LIKE '%O''Reilly%'"));
        assertTrue(sqlText.contains("INSUBFOLDER '/Archief'"));
    }

    @Test
    void splitRateLimiterSeparatesReadTierFromWriteAndAuthTiers() throws Exception {
        rateLimitFilter.setLimitOverridesForTest(10, 2, 1);

        // Read tier allows multiple PROPFIND/GET requests with X-RateLimit-Tier: read
        HttpResponse<String> r1 = send("GET", "/api/v1/info", null, "elwin");
        assertEquals(200, r1.statusCode());
        assertEquals("read", r1.headers().firstValue("X-RateLimit-Tier").orElse(""));
        assertEquals("10", r1.headers().firstValue("X-RateLimit-Limit").orElse(""));

        // Write tier enforces its own stricter budget independently of reads
        assertEquals(201, send("PUT", "/api/v1/nodes/content?path=/w1.txt", "a", "elwin").statusCode());
        assertEquals(201, send("PUT", "/api/v1/nodes/content?path=/w2.txt", "b", "elwin").statusCode());
        HttpResponse<String> w3 = send("PUT", "/api/v1/nodes/content?path=/w3.txt", "c", "elwin");
        assertEquals(429, w3.statusCode());
        assertEquals("write", w3.headers().firstValue("X-RateLimit-Tier").orElse(""));

        // Reads still succeed even when write bucket is exhausted!
        assertEquals(200, send("GET", "/api/v1/info", null, "elwin").statusCode());
    }

    @Test
    void isvdKeycloakGroupClaimsDrivePerRoleBinaryContentDownloadDlpLimits() throws Exception {
        // 1. Verify Keycloak + IBM ISVD LDAP claim extraction (memberOf / isvd_groups / short CN matching)
        JsonObject jwtClaims = new JsonObject()
                .put("preferred_username", "jan.jansen")
                .put("name", "Jan Jansen")
                .put("memberOf", new JsonArray().add("CN=FN_Readers,OU=Groups,O=ISVD"))
                .put("isvd_groups", new JsonArray().add("CN=GRP_BulkExport,OU=Groups,O=ISVD"));
        GatewayPrincipal isvdPrincipal = oidcClient.buildPrincipal(jwtClaims, new JsonObject(), "jwt-token");
        assertTrue(isvdPrincipal.hasAnyRoleOrGroup(java.util.List.of("FN_Readers")));
        assertTrue(isvdPrincipal.hasAnyRoleOrGroup(java.util.List.of("/FN_Readers")));
        assertTrue(isvdPrincipal.hasAnyRoleOrGroup(java.util.List.of("CN=GRP_BulkExport,OU=Groups,O=ISVD")));

        // Highest matching role limit wins (reader=60, compliance_officer via GRP_BulkExport=600 -> 600)
        ContentDownloadRateLimiter.QuotaResolution resolved = contentDownloadRateLimiter.resolveQuota(isvdPrincipal);
        assertEquals(600, resolved.limitPerMinute());
        assertTrue(resolved.matchedRoleIds().contains("reader"));
        assertTrue(resolved.matchedRoleIds().contains("compliance_officer"));

        // 2. Upload a real binary document
        assertEquals(201, send("PUT", "/api/v1/nodes/content?path=/contract.pdf", "%PDF-1.7-secret", "elwin").statusCode());

        // 3. Zero-content roles (zoeker / admin) are immediately blocked from binary downloads (403 + DLP alert)
        HttpResponse<String> blockedZoeker = send("GET", "/api/v1/nodes/content?path=/contract.pdf", null, "zoeker");
        assertEquals(403, blockedZoeker.statusCode());
        assertEquals("0", blockedZoeker.headers().firstValue("X-RateLimit-Limit").orElse(""));
        assertTrue(alertEmitter.recentAlerts().stream()
                .anyMatch(a -> a.type() == SecurityAlertEmitter.AlertType.CONTENT_DOWNLOAD_SPIKE));

        // 4. Lower 'reader' DLP download quota dynamically to 2/min via REST API (no code release!)
        JsonObject readerRole = new JsonObject()
                .put("roleId", "reader")
                .put("label", "Lezer (Inzien)")
                .put("shortCode", "INZIEN")
                .put("symbol", "📖")
                .put("color", "#059669")
                .put("boundGroups", new JsonArray().add("CN=FN_Readers,OU=Groups,O=ISVD").add("fnp8-reader"))
                .put("contentDownloadRateLimitPerMin", 2)
                .put("capabilities", new JsonObject()
                        .put("NODE_VIEW_META", "BOTH")
                        .put("CONTENT_READ", "DOCUMENT_ONLY"));
        assertEquals(200, send("PUT", "/api/v1/roles/reader", readerRole.encode(), "elwin").statusCode());

        // Reader gets 2 binary downloads, 3rd returns 429 Too Many Requests while metadata reads keep succeeding
        HttpResponse<String> d1 = send("GET", "/api/v1/nodes/content?path=/contract.pdf", null, "lezer");
        assertEquals(200, d1.statusCode());
        assertEquals("content-download", d1.headers().firstValue("X-RateLimit-Tier").orElse(""));
        assertEquals("reader", d1.headers().firstValue("X-RateLimit-Profile").orElse(""));
        assertEquals("2", d1.headers().firstValue("X-RateLimit-Limit").orElse(""));

        assertEquals(200, send("GET", "/api/v1/nodes/content?path=/contract.pdf", null, "lezer").statusCode());
        assertEquals(429, send("GET", "/api/v1/nodes/content?path=/contract.pdf", null, "lezer").statusCode());

        // Metadata endpoints for the same user remain completely unaffected!
        assertEquals(200, send("GET", "/api/v1/nodes?path=/contract.pdf", null, "lezer").statusCode());
        assertEquals(200, send("GET", "/api/v1/search?q=contract", null, "lezer").statusCode());

        // Another user (compliance_officer: 600/min) has an independent higher per-user quota
        HttpResponse<String> compDl = send("GET", "/api/v1/nodes/content?path=/contract.pdf", null, "compliance");
        assertEquals(200, compDl.statusCode());
        assertEquals("600", compDl.headers().firstValue("X-RateLimit-Limit").orElse(""));
    }

    @Test
    void documentTextExtractorAndFolderMetadataOverlayWork() throws Exception {
        // 1. Plain text & XML extraction
        String txt = DocumentTextExtractor.extract(
                "notitie.txt", "text/plain",
                new ByteArrayInputStream("Geheim contract Bakker BV 2026".getBytes(StandardCharsets.UTF_8)),
                1024 * 1024
        );
        assertTrue(txt.contains("Bakker BV 2026"));

        // 2. Synthetic OOXML (.docx) ZIP extraction
        ByteArrayOutputStream zipOut = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(zipOut)) {
            zos.putNextEntry(new ZipEntry("word/document.xml"));
            zos.write("<w:document><w:body><w:p><w:r><w:t>Jaarverslag OpenSearch FileNet</w:t></w:r></w:p></w:body></w:document>"
                    .getBytes(StandardCharsets.UTF_8));
            zos.closeEntry();
        }
        String docxText = DocumentTextExtractor.extract(
                "jaarverslag.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                new ByteArrayInputStream(zipOut.toByteArray()),
                1024 * 1024
        );
        assertTrue(docxText.contains("Jaarverslag OpenSearch FileNet"));

        // 3. AppStateStore node-metadata overlay (powers FileNet smart folders & icons without schema edits)
        DavPath archivePath = DavPath.of("/Demo/Archief-2025");
        fsStateStore.saveNodeMetadata(archivePath, Map.of(
                "urn:ecm:folder:policy|allowFiles", "false",
                "urn:ecm:folder:policy|allowSubfolders", "false",
                "urn:ecm:folder:policy|folderType", "archief"
        ));
        Map<String, String> loaded = fsStateStore.findNodeMetadata(archivePath);
        assertEquals("false", loaded.get("urn:ecm:folder:policy|allowFiles"));
        assertEquals("archief", loaded.get("urn:ecm:folder:policy|folderType"));

        fsStateStore.deleteNodeMetadata(DavPath.of("/Demo"));
        assertTrue(fsStateStore.findNodeMetadata(archivePath).isEmpty());

        // 4. Native FileNet P8 5.7 CBR CONTAINS SearchSQL builder (escapes quotes + respects folder scope)
        var cbrSql = FileNetSearchAdapter.buildCbrDocumentSearchSql("O'Brien", "/Dossiers", 25);
        String sqlStr = cbrSql.toString();
        assertTrue(sqlStr.contains("CONTAINS(d.*, 'O''Brien')"));
        assertTrue(sqlStr.contains("d.This INSUBFOLDER '/Dossiers'"));
    }

    @Test
    void fileNetMaskDecoderAndLayerMetadataExposeAccurateAccessLevelsAndDepth() throws Exception {
        // 1. Capabilities API exposes 12 FileNet-native vs 11 Gateway-policy capabilities
        HttpResponse<String> capRes = send("GET", "/api/v1/capabilities", null, "elwin");
        assertEquals(200, capRes.statusCode());
        JsonObject caps = new JsonObject(capRes.body());
        assertEquals(12, caps.getInteger("fileNetNativeCount"));
        assertEquals(11, caps.getInteger("gatewayPolicyCount"));

        // 2. Roles API includes decoded FileNet folder & document masks
        HttpResponse<String> rolesRes = send("GET", "/api/v1/roles", null, "elwin");
        assertEquals(200, rolesRes.statusCode());
        JsonArray rolesArr = new JsonObject(rolesRes.body()).getJsonArray("roles");
        JsonObject editorRole = rolesArr.stream()
                .map(JsonObject.class::cast)
                .filter(r -> "editor".equals(r.getString("roleId")))
                .findFirst()
                .orElseThrow();
        JsonObject decodedDoc = editorRole.getJsonObject("decodedDocumentMask");
        assertEquals("MAJOR_VERSION_DOCUMENT", decodedDoc.getString("matchedLevelCode"));
        assertEquals("full", decodedDoc.getJsonObject("summaryBars").getString("content"));
        assertTrue(decodedDoc.getJsonArray("grantedRights").size() >= 8);

        // 3. Direct FileNetAccessMaskDecoder verification on official FileNet preset masks
        JsonObject folderFull = nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.decode(
                nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.FULL_CONTROL_FOLDER_MASK, true
        );
        assertEquals("FULL_CONTROL_FOLDER", folderFull.getString("matchedLevelCode"));
        assertEquals("full", folderFull.getJsonObject("summaryBars").getString("admin"));

        JsonObject docReadOnly = nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.decode(
                nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.VIEW_CONTENT_MASK, false
        );
        assertEquals("VIEW_CONTENT", docReadOnly.getString("matchedLevelCode"));
        assertEquals("none", docReadOnly.getJsonObject("summaryBars").getString("edit"));
        assertEquals("Alleen dit object (0)", nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.describeDepth(0));
        assertEquals("Dit object + hele onderliggende boom (-1)",
                nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.describeDepth(-1));
    }

    @Test
    void enterprisePhasesOneToThreeAdminContextAuditPolicyAndEffectiveMaskWorkEndToEnd() throws Exception {
        // 1. Admin context endpoint returns caller identity, admin flags, and allowedScopes
        HttpResponse<String> ctxRes = send("GET", "/api/v1/admin/context", null, "elwin");
        assertEquals(200, ctxRes.statusCode());
        JsonObject adminCtx = new JsonObject(ctxRes.body());
        assertTrue(adminCtx.getBoolean("isCentralAdmin"));
        assertTrue(adminCtx.getBoolean("canManageRoles"));
        assertTrue(adminCtx.getBoolean("canManageScopes"));

        // 2. Scope with groupsOnly flag persists and matches prefixes/paths accurately
        JsonObject scopeReq = new JsonObject()
                .put("label", "Financien")
                .put("rootPath", "/Financien")
                .put("groupPrefixes", new JsonArray().add("AD_FIN_"))
                .put("delegatedAdminGroups", new JsonArray().add("AD_FIN_Admins"))
                .put("groupsOnly", true);
        HttpResponse<String> scopeSave = send("PUT", "/api/v1/scopes/fin", scopeReq.encode(), "elwin");
        assertEquals(200, scopeSave.statusCode());
        assertTrue(new JsonObject(scopeSave.body()).getJsonObject("scope").getBoolean("groupsOnly"));

        // 3. Layer-2 Gateway Policy (DLP blockDownload + maxFileSizeMb) persists, enforces, and audits
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/").put("name", "DlpTest").encode(), "elwin").statusCode());
        assertEquals(201, send("PUT", "/api/v1/nodes/content?path=/DlpTest/secret.txt",
                "geheim-contract", "elwin").statusCode());
        JsonObject policyReq = new JsonObject()
                .put("path", "/DlpTest")
                .put("allowFiles", true)
                .put("allowSubfolders", false)
                .put("blockDownload", true)
                .put("maxFileSizeMb", 10)
                .put("reason", "Vertrouwelijk DLP-beleid")
                .put("auditReason", "INC-2026-001");
        HttpResponse<String> policySave = send("PUT", "/api/v1/nodes/policy", policyReq.encode(), "elwin");
        assertEquals(200, policySave.statusCode());
        assertTrue(new JsonObject(policySave.body()).getJsonObject("policy").getBoolean("blockDownload"));

        // Download with ?download=true is blocked by DLP policy
        HttpResponse<String> dlBlocked = send("GET", "/api/v1/nodes/content?path=/DlpTest/secret.txt&download=true", null, "elwin");
        assertEquals(403, dlBlocked.statusCode());

        // Audit log contains the SAVE_POLICY entry with ticket number and before/after snapshot
        HttpResponse<String> auditRes = send("GET", "/api/v1/acl/audit-log?pathPrefix=/DlpTest", null, "elwin");
        assertEquals(200, auditRes.statusCode());
        JsonArray entries = new JsonObject(auditRes.body()).getJsonArray("entries");
        assertEquals(1, entries.size());
        assertEquals("SAVE_POLICY", entries.getJsonObject(0).getString("action"));
        assertEquals("INC-2026-001", entries.getJsonObject(0).getString("reason"));

        // 4. FileNet effective mask evaluator enforces exact CPE precedence (ALLOW union minus DENY + #CREATOR-OWNER)
        JsonArray livePerms = new JsonArray()
                .add(new JsonObject()
                        .put("granteeName", "AD_FIN_Editors")
                        .put("accessType", "ALLOW")
                        .put("accessMask", nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.MAJOR_VERSION_DOCUMENT_MASK)
                        .put("sourceCategory", "DIRECT")
                        .put("sourceLabel", "Direct"))
                .add(new JsonObject()
                        .put("granteeName", "AD_FIN_NoDelete")
                        .put("accessType", "DENY")
                        .put("accessMask", com.filenet.api.constants.AccessRight.WRITE_AS_INT)
                        .put("sourceCategory", "DIRECT")
                        .put("sourceLabel", "Direct"))
                .add(new JsonObject()
                        .put("granteeName", "#CREATOR-OWNER")
                        .put("accessType", "ALLOW")
                        .put("accessMask", com.filenet.api.constants.AccessRight.WRITE_ACL_AS_INT)
                        .put("sourceCategory", "DEFAULT")
                        .put("sourceLabel", "Standaard"));
        JsonObject eval = nl.ecm.gateway.core.rbac.FileNetAccessMaskDecoder.evaluateEffectiveMask(
                livePerms, false, "jdoe", Set.of("AD_FIN_Editors", "AD_FIN_NoDelete"), "jdoe", "jdoe"
        );
        int effectiveMask = eval.getInteger("effectiveMask");
        // DENY WRITE beats ALLOW WRITE
        assertEquals(0, effectiveMask & com.filenet.api.constants.AccessRight.WRITE_AS_INT);
        // ALLOW VIEW_CONTENT still stands
        assertEquals(com.filenet.api.constants.AccessRight.VIEW_CONTENT_AS_INT,
                effectiveMask & com.filenet.api.constants.AccessRight.VIEW_CONTENT_AS_INT);
        // #CREATOR-OWNER grants WRITE_ACL because owner == jdoe
        assertTrue(eval.getBoolean("hasWriteAcl"));
        assertEquals(3, eval.getJsonArray("contributions").size());
    }

    @Test
    void brokenInheritanceEmptyOrExpiredAclFailsClosedAndDepthIsEnforced() {
        GatewayPrincipal reader = GatewayPrincipal.oidc("alice", "Alice", Set.of("fnp8-reader"), Set.of("GRP_Lezers"), null);

        // 1. Broken inheritance with EMPTY local assignments MUST fail closed (no fallback to global bindings!)
        DavPath closedPath = DavPath.of("/ClosedVault");
        fsStateStore.saveNodeAcl(new NodeAcl(closedPath, false, List.of(), Instant.now(), "elwin"));
        EffectivePermissions closedPerms = evaluator.evaluate(fsStateStore, reader, closedPath);
        assertTrue(closedPerms.aclConfiguredOnHierarchy());
        assertFalse(closedPerms.allows(EcmCapability.NODE_VIEW_META, true));
        assertFalse(closedPerms.allows(EcmCapability.CONTENT_READ, false));

        // 2. Broken inheritance with EXPIRED assignment MUST fail closed
        DavPath expiredPath = DavPath.of("/ExpiredVault");
        AclAssignment expired = new AclAssignment(
                "GRP_Lezers", AclAssignment.GranteeType.GROUP, "reader",
                Set.of(), Set.of(), Instant.now().minusSeconds(60), null, -1
        );
        fsStateStore.saveNodeAcl(new NodeAcl(expiredPath, false, List.of(expired), Instant.now(), "elwin"));
        EffectivePermissions expiredPerms = evaluator.evaluate(fsStateStore, reader, expiredPath);
        assertTrue(expiredPerms.aclConfiguredOnHierarchy());
        assertFalse(expiredPerms.allows(EcmCapability.CONTENT_READ, false));

        // 3. inheritableDepth=0 applies ONLY to the folder itself, NOT to children
        DavPath depthZeroPath = DavPath.of("/DepthZero");
        AclAssignment nonInheritable = new AclAssignment(
                "GRP_Lezers", AclAssignment.GranteeType.GROUP, "reader",
                Set.of(), Set.of(), null, null, 0
        );
        fsStateStore.saveNodeAcl(new NodeAcl(depthZeroPath, false, List.of(nonInheritable), Instant.now(), "elwin"));
        assertTrue(evaluator.evaluate(fsStateStore, reader, depthZeroPath).allows(EcmCapability.NODE_VIEW_META, true));
        assertFalse(evaluator.evaluate(fsStateStore, reader, DavPath.of("/DepthZero/SubDoc.pdf"))
                .allows(EcmCapability.CONTENT_READ, false));

        // 4. LEGAL_HOLD_MANAGE must NOT carry WRITE_ACL_AS_INT (privilege escalation guardrail)
        assertEquals(0, EcmCapability.LEGAL_HOLD_MANAGE.fileNetAccessMask()
                & com.filenet.api.constants.AccessRight.WRITE_ACL_AS_INT);
    }

    @Test
    void owaspApi5BlocksNonAdminEndpointsAndDlpBlocksPlainDownloadsAndWebDavGet() throws Exception {
        // 1. Non-admin persona ('lezer') MUST receive 403 on all admin/ACL/reindex/directory endpoints
        JsonObject aclBody = new JsonObject().put("path", "/").put("inheritFromParent", true).put("assignments", new JsonArray());
        assertEquals(403, send("PUT", "/api/v1/acl", aclBody.encode(), "lezer").statusCode());
        assertEquals(403, send("DELETE", "/api/v1/acl?path=/", null, "lezer").statusCode());
        assertEquals(403, send("POST", "/api/v1/search/reindex", "{}", "lezer").statusCode());
        assertEquals(403, send("POST", "/api/v1/search/filenet/setup-cbr", "{}", "lezer").statusCode());
        assertEquals(403, send("GET", "/api/v1/directory/users?q=a", null, "lezer").statusCode());
        assertEquals(403, send("GET", "/api/v1/acl/audit-log", null, "lezer").statusCode());

        // 2. DLP blockDownload=true MUST block REST content download even WITHOUT ?download=true AND WebDAV GET
        assertEquals(201, send("POST", "/api/v1/nodes/folder",
                new JsonObject().put("parentPath", "/").put("name", "DlpStrict").encode(), "elwin").statusCode());
        assertEquals(201, send("PUT", "/api/v1/nodes/content?path=/DlpStrict/secret.txt",
                "top-secret", "elwin").statusCode());
        JsonObject policyReq = new JsonObject()
                .put("path", "/DlpStrict")
                .put("allowFiles", true)
                .put("allowSubfolders", true)
                .put("blockDownload", true)
                .put("reason", "Strict DLP");
        assertEquals(200, send("PUT", "/api/v1/nodes/policy", policyReq.encode(), "elwin").statusCode());

        // Plain REST GET without &download=true MUST be blocked (403)
        assertEquals(403, send("GET", "/api/v1/nodes/content?path=/DlpStrict/secret.txt", null, "elwin").statusCode());
        // WebDAV GET on the same folder MUST also be blocked (403)
        HttpResponse<String> webdavGet = client.send(
                HttpRequest.newBuilder(baseUri.resolve("/DlpStrict/secret.txt")).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
        );
        assertEquals(403, webdavGet.statusCode());
    }

    private JsonObject simulate(String path, String userId, String group) throws Exception {
        JsonObject req = new JsonObject()
                .put("path", path)
                .put("userId", userId)
                .put("groups", new JsonArray().add(group));
        HttpResponse<String> res = send("POST", "/api/v1/acl/simulate", req.encode(), "elwin");
        assertEquals(200, res.statusCode());
        return new JsonObject(res.body());
    }

    private HttpResponse<String> send(String method, String path, String body, String devUser) throws Exception {
        HttpRequest.BodyPublisher pub = body == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8);
        HttpRequest.Builder builder = HttpRequest.newBuilder(baseUri.resolve(path)).method(method, pub);
        if (body != null) {
            builder.header("Content-Type", "application/json");
        }
        if (devUser != null) {
            builder.header("X-Wopi-Dev-User", devUser);
        }
        return client.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }
}
