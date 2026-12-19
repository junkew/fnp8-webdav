package nl.ecm.gateway;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.filesystem.LocalFileSystemDavRepository;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DavVersionRepository;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Contract test proving that multiple ECM adapters ({@link InMemoryDavRepository} and
 * {@link LocalFileSystemDavRepository} — and future adapters like OpenText) fulfill the exact
 * same {@link DavRepository} + {@link DavVersionRepository} semantics.
 */
@QuarkusTest
class RepositoryContractTest {

    @Inject
    InMemoryDavRepository memoryRepo;

    @Inject
    LocalFileSystemDavRepository fileSystemRepo;

    @Test
    void inMemoryRepositorySatisfiesEcmContract() throws Exception {
        memoryRepo.reset();
        memoryRepo.setReadOnly(false);
        memoryRepo.setVersioningPolicy(VersioningPolicy.MINOR_ON_PUT);
        verifyRepositoryContract(memoryRepo, memoryRepo);
    }

    @Test
    void localFileSystemSandboxRepositorySatisfiesEcmContract(@TempDir Path tempSandbox) throws Exception {
        fileSystemRepo.setRootDirOverride(tempSandbox);
        fileSystemRepo.setVersioningPolicyOverride(VersioningPolicy.MINOR_ON_PUT);
        try {
            verifyRepositoryContract(fileSystemRepo, fileSystemRepo);
        } finally {
            fileSystemRepo.setRootDirOverride(null);
            fileSystemRepo.setVersioningPolicyOverride(null);
        }
    }

    private void verifyRepositoryContract(DavRepository repo, DavVersionRepository versions) throws Exception {
        GatewayPrincipal user = GatewayPrincipal.serviceAccount("contract-tester");

        // 0. Root collection ID and ETag must remain stable across consecutive lookups (Windows MiniRedir caching)
        DavNode rootFirst = repo.find(user, DavPath.of("/")).orElseThrow();
        DavNode rootSecond = repo.find(user, DavPath.of("/")).orElseThrow();
        assertEquals(rootFirst.id(), rootSecond.id());
        assertEquals(rootFirst.etag(), rootSecond.etag());

        // 1. Create folder & document
        DavPath folder = DavPath.of("/projects");
        DavPath docPath = DavPath.of("/projects/brief.docx");
        repo.createCollection(user, folder);

        DavDocument v1 = repo.putDocument(user, docPath, bytes("v1-body"), 7, "text/xml", null);
        assertEquals("application/vnd.openxmlformats-officedocument.wordprocessingml.document", v1.contentType());
        assertEquals("1.0", v1.versionLabel());

        // 2. MINOR_ON_PUT increments minor versions and promoteVersion() upgrades to 2.0
        DavDocument v11 = repo.putDocument(user, docPath, bytes("v11-body"), 8, null, null);
        assertEquals("1.1", v11.versionLabel());
        DavDocument v2 = versions.promoteVersion(user, docPath);
        assertEquals("2.0", v2.versionLabel());

        // 3. Reservation update (used by WOPI 5-min throttling) + checkin -> 3.0
        versions.updateReservationContent(user, docPath, bytes("res-draft"), 9, null);
        try (DavContentStream stream = repo.openContent(user, docPath)) {
            assertEquals("res-draft", new String(stream.stream().readAllBytes(), StandardCharsets.UTF_8));
        }
        DavDocument v3 = versions.checkin(user, docPath, true);
        assertEquals("3.0", v3.versionLabel());

        List<DavVersion> history = versions.listVersions(user, docPath);
        assertTrue(history.size() >= 3);
        assertTrue(history.stream().anyMatch(v -> "3.0".equals(v.versionLabel())));

        // 4. Custom property persistence
        DavPropertyName customProp = new DavPropertyName("urn:ecm:custom", "CaseId");
        Map<DavPropertyName, Integer> patchResults = repo.updateProperties(user, docPath, List.of(
                new DavPropertyUpdate(DavPropertyUpdate.Operation.SET, customProp, "CASE-99")
        ));
        assertEquals(200, patchResults.get(customProp));
        DavNode fetched = repo.find(user, docPath).orElseThrow();
        assertEquals("CASE-99", fetched.customProperties().get(customProp));

        // 5. Copy, move, delete
        DavPath copied = DavPath.of("/projects/brief-copy.docx");
        repo.copy(user, docPath, copied, false);
        assertTrue(repo.find(user, copied).isPresent());
        repo.delete(user, copied);
        assertFalse(repo.find(user, copied).isPresent());
    }

    private static ByteArrayInputStream bytes(String s) {
        return new ByteArrayInputStream(s.getBytes(StandardCharsets.UTF_8));
    }
}
