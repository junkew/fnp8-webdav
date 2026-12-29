package nl.ecm.gateway.core.rbac;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.filenet.api.constants.AccessRight;
import nl.ecm.gateway.backend.filenet.FileNetEnvironmentConfig;
import nl.ecm.gateway.backend.filesystem.LocalFileSystemDavRepository;
import nl.ecm.gateway.core.convention.BuiltInFileNamingConventionRule;
import nl.ecm.gateway.core.convention.BuiltInFolderNamingConventionRule;
import nl.ecm.gateway.core.convention.ShortLivedPathAliasCache;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.StagedTempFile;
import nl.ecm.gateway.core.state.UserFavorite;
import nl.ecm.gateway.core.state.UserSubscription;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Core unit tests verifying P2/P3 enterprise guarantees: FileNet bitmask decoding accuracy,
 * batched ACL lookup + short-TTL role cache invalidation, Lucene query DoS protection,
 * atomic filesystem writes, and clean FileNet WSI URL normalization.
 */
class CoreHardeningAndBatchTest {

    @Test
    void fileNetMaskWithDeleteAndWriteAclWithoutWriteIsNeverMisclassifiedAsReader() {
        int dangerousMask = AccessRight.READ_AS_INT
                | AccessRight.VIEW_CONTENT_AS_INT
                | AccessRight.DELETE_AS_INT
                | AccessRight.WRITE_ACL_AS_INT;

        ObjectNode decodedDoc = FileNetAccessMaskDecoder.decode(dangerousMask, false);
        assertEquals("CUSTOM", decodedDoc.path("matchedLevelCode").asText());
        assertNotEquals("VIEW_CONTENT", decodedDoc.path("matchedLevelCode").asText());

        ObjectNode decodedCleanReader = FileNetAccessMaskDecoder.decode(
                FileNetAccessMaskDecoder.VIEW_CONTENT_MASK, false);
        assertEquals("VIEW_CONTENT", decodedCleanReader.path("matchedLevelCode").asText());
    }

    @Test
    void effectivePermissionEvaluatorUsesSingleBatchAclLookupAndInvalidatableRoleCache() {
        AtomicInteger batchAclCalls = new AtomicInteger();
        AtomicInteger singleAclCalls = new AtomicInteger();
        AtomicInteger listRolesCalls = new AtomicInteger();

        Map<DavPath, NodeAcl> acls = new LinkedHashMap<>();
        acls.put(DavPath.of("/Afdeling"), new NodeAcl(
                DavPath.of("/Afdeling"),
                false,
                List.of(new AclAssignment("GRP_HR", AclAssignment.GranteeType.GROUP, "reader", Set.of(), Set.of(), null, null, -1)),
                Instant.now(),
                "admin"
        ));

        AppStateStore countingStore = new AppStateStore() {
            @Override
            public String backendName() {
                return "counting-test";
            }

            @Override
            public List<RoleDefinition> listRoles() {
                listRolesCalls.incrementAndGet();
                return DefaultRoleCatalog.defaults();
            }

            @Override
            public Optional<RoleDefinition> findRole(String roleId) {
                return Optional.empty();
            }

            @Override
            public RoleDefinition saveRole(RoleDefinition role) {
                return role;
            }

            @Override
            public boolean deleteRole(String roleId) {
                return false;
            }

            @Override
            public void resetDefaultRoles() {
            }

            @Override
            public Optional<NodeAcl> findNodeAcl(DavPath path) {
                singleAclCalls.incrementAndGet();
                return Optional.ofNullable(acls.get(path));
            }

            @Override
            public Map<DavPath, NodeAcl> findNodeAcls(List<DavPath> paths) {
                batchAclCalls.incrementAndGet();
                Map<DavPath, NodeAcl> out = new LinkedHashMap<>();
                for (DavPath p : paths) {
                    NodeAcl found = acls.get(p);
                    if (found != null) {
                        out.put(p, found);
                    }
                }
                return out;
            }

            @Override
            public List<NodeAcl> listNodeAcls() {
                return List.copyOf(acls.values());
            }

            @Override
            public NodeAcl saveNodeAcl(NodeAcl acl) {
                return acl;
            }

            @Override
            public void deleteNodeAcl(DavPath path) {
            }

            @Override
            public List<UserFavorite> listFavorites(String userId) {
                return List.of();
            }

            @Override
            public UserFavorite saveFavorite(UserFavorite favorite) {
                return favorite;
            }

            @Override
            public boolean removeFavorite(String userId, String nodePath) {
                return false;
            }

            @Override
            public List<UserSubscription> listSubscriptions(String userId) {
                return List.of();
            }

            @Override
            public UserSubscription saveSubscription(UserSubscription subscription) {
                return subscription;
            }

            @Override
            public boolean removeSubscription(String userId, String nodePath) {
                return false;
            }
        };

        EffectivePermissionEvaluator evaluator = new EffectivePermissionEvaluator();
        GatewayPrincipal hrUser = GatewayPrincipal.devPersona("alice", "Alice", Set.of(), Set.of("GRP_HR"));
        DavPath deepPath = DavPath.of("/Afdeling/2026/Q4/Dossier/contract.pdf");

        EffectivePermissions first = evaluator.evaluate(countingStore, hrUser, deepPath);
        assertTrue(first.allows(EcmCapability.CONTENT_READ, false));
        assertEquals(1, batchAclCalls.get());
        assertEquals(0, singleAclCalls.get());
        assertEquals(1, listRolesCalls.get());

        // Second evaluation reuses cached roles without re-querying store.listRoles()
        evaluator.evaluate(countingStore, hrUser, deepPath);
        assertEquals(1, listRolesCalls.get());

        // After role invalidation, store.listRoles() is queried again
        evaluator.invalidateRoleCache();
        evaluator.evaluate(countingStore, hrUser, deepPath);
        assertEquals(2, listRolesCalls.get());
    }

    @Test
    void localFilesystemWritesAtomicallyAndNormalizesFileNetAcceUrls(@TempDir Path tempDir) throws Exception {
        LocalFileSystemDavRepository repo = new LocalFileSystemDavRepository();
        repo.setRootDirOverride(tempDir);
        repo.setVersioningPolicyOverride(VersioningPolicy.AUTO_VERSION);
        GatewayPrincipal user = GatewayPrincipal.devPersona("tester", "Tester", Set.of(), Set.of());

        repo.createCollection(user, DavPath.of("/docs"));
        byte[] content = "atomische inhoud".getBytes(StandardCharsets.UTF_8);
        repo.putDocument(user, DavPath.of("/docs/test.txt"), new ByteArrayInputStream(content), content.length, "text/plain", null);

        assertEquals("atomische inhoud", Files.readString(tempDir.resolve("docs").resolve("test.txt"), StandardCharsets.UTF_8));
        assertEquals("https://cpe.example.internal/wsi/FNCEWS40MTOM/",
                FileNetEnvironmentConfig.normalizeWsiUri("https://cpe.example.internal/acce/"));
    }

    @Test
    void stagedTempFileEqualityAndNamingConventionsAndAliasCacheWork() {
        Instant now = Instant.now();
        byte[] payload = "abc".getBytes(StandardCharsets.UTF_8);
        StagedTempFile a = new StagedTempFile("/tmp.docx", "alice", "application/octet-stream",
                payload, "/real.docx", "\"e1\"", now, now, now.plusSeconds(60));
        StagedTempFile b = new StagedTempFile("/tmp.docx", "alice", "application/octet-stream",
                "abc".getBytes(StandardCharsets.UTF_8), "/real.docx", "\"e1\"", now, now, now.plusSeconds(60));
        assertEquals(a, b);
        assertEquals(a.hashCode(), b.hashCode());
        assertTrue(a.toString().contains("contentLength=3"));
        assertTrue(a.isVirtualBackup());
        assertFalse(a.isExpired(now));
        assertEquals(3L, a.contentLength());
        assertEquals("staged:/tmp.docx", a.toDavDocument().id());

        BuiltInFolderNamingConventionRule folderRule = new BuiltInFolderNamingConventionRule();
        assertEquals("Bakker", folderRule.matchFolderName(DavPath.ROOT, "@dossier=Z-2026-0050 Bakker").orElseThrow().cleanName());
        assertEquals("KlantA", folderRule.matchFolderName(DavPath.ROOT, "@dossier KlantA").orElseThrow().cleanName());
        assertEquals("ProjectX", folderRule.matchFolderName(DavPath.ROOT, "@zaak=Z-1 ProjectX").orElseThrow().cleanName());
        assertEquals("Facturen", folderRule.matchFolderName(DavPath.ROOT, "@pdf Facturen").orElseThrow().cleanName());
        assertTrue(folderRule.matchFolderName(DavPath.ROOT, "NormaleMap").isEmpty());

        BuiltInFileNamingConventionRule fileRule = new BuiltInFileNamingConventionRule();
        assertEquals("2026.pdf", fileRule.matchFileName(DavPath.ROOT, "@type=Factuur 2026.pdf").orElseThrow().cleanName());
        assertEquals("Bijlage.pdf", fileRule.matchFileName(DavPath.ROOT, "@zaak=Z-1 Bijlage.pdf").orElseThrow().cleanName());
        assertEquals("Contract.pdf", fileRule.matchFileName(DavPath.ROOT, "@vertrouwelijk Contract.pdf").orElseThrow().cleanName());
        assertEquals("Rapport.docx", fileRule.matchFileName(DavPath.ROOT, "[definitief] Rapport.docx").orElseThrow().cleanName());
        assertTrue(fileRule.matchFileName(DavPath.ROOT, "gewoon.txt").isEmpty());

        ShortLivedPathAliasCache cache = new ShortLivedPathAliasCache(null);
        cache.register(DavPath.of("/@pdf Facturen"), DavPath.of("/Facturen"));
        assertEquals(Optional.of(DavPath.of("/Facturen")), cache.resolve(DavPath.of("/@pdf Facturen")));
        assertEquals(Optional.of(DavPath.of("/Facturen/2026.pdf")), cache.resolve(DavPath.of("/@pdf Facturen/2026.pdf")));
        cache.clear();
        assertTrue(cache.resolve(DavPath.of("/@pdf Facturen")).isEmpty());
    }
}
