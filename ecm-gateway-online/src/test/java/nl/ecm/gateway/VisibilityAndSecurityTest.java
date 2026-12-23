package nl.ecm.gateway;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;

import io.quarkus.runtime.LaunchMode;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import nl.ecm.gateway.backend.memory.InMemoryDavRepository;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.config.WopiConfig;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.RepositoryRegistry;
import nl.ecm.gateway.security.SecurityPostureValidator;
import nl.ecm.gateway.security.TransportSecurityFilter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies the {@link FilteringDavRepository} visibility decorator (hiding {@code /CodeModules},
 * {@code IsHiddenContainer=true} folders, and OS junk with admin role bypass) as well as
 * {@link TransportSecurityFilter} and {@link SecurityPostureValidator} production guards.
 */
@QuarkusTest
class VisibilityAndSecurityTest {

    @TestHTTPResource("/")
    URI baseUri;

    @Inject
    InMemoryDavRepository rawMemoryRepo;

    @Inject
    RepositoryRegistry repositoryRegistry;

    @Inject
    TransportSecurityFilter transportSecurityFilter;

    @Inject
    SecurityPostureValidator postureValidator;

    @Inject
    GatewayConfig gatewayConfig;

    @Inject
    WopiConfig wopiConfig;

    private final HttpClient http = HttpClient.newHttpClient();

    @BeforeEach
    void reset() {
        rawMemoryRepo.reset();
        rawMemoryRepo.setReadOnly(false);
        transportSecurityFilter.setRequireHttpsOverride(null);
    }

    @AfterEach
    void cleanup() {
        transportSecurityFilter.setRequireHttpsOverride(null);
    }

    @Test
    void visibilityDecoratorHidesCodeModulesAndIsHiddenContainerFoldersUnlessAdmin() {
        GatewayPrincipal regularUser = GatewayPrincipal.oidc("alice", "Alice", Set.of("fnp8-editor"), Set.of(), null);
        GatewayPrincipal adminUser = GatewayPrincipal.oidc("boss", "Admin", Set.of("admin"), Set.of(), null);

        // Seed raw backend with normal folder, /CodeModules, and a custom folder marked IsHiddenContainer=true
        rawMemoryRepo.createCollection(adminUser, DavPath.of("/Zaken"));
        rawMemoryRepo.createCollection(adminUser, DavPath.of("/CodeModules"));
        rawMemoryRepo.createCollection(adminUser, DavPath.of("/SystemInternals"));
        rawMemoryRepo.updateProperties(adminUser, DavPath.of("/SystemInternals"), List.of(
                new DavPropertyUpdate(
                        DavPropertyUpdate.Operation.SET,
                        new DavPropertyName("urn:filenet:p8:props", "IsHiddenContainer"),
                        "true"
                )
        ));

        FilteringDavRepository filtered = repositoryRegistry.active();

        // Regular user only sees /Zaken among folders (CodeModules and SystemInternals are hidden!)
        List<String> regularVisibleFolders = filtered.listChildren(regularUser, DavPath.ROOT)
                .stream().filter(DavNode::isCollection).map(DavNode::displayName).toList();
        assertEquals(List.of("Zaken"), regularVisibleFolders);
        assertTrue(filtered.find(regularUser, DavPath.of("/CodeModules")).isEmpty());
        assertTrue(filtered.find(regularUser, DavPath.of("/SystemInternals")).isEmpty());

        // Admin user bypasses visibility policies and sees all three folders
        List<String> adminVisible = filtered.listChildren(adminUser, DavPath.ROOT)
                .stream().map(DavNode::displayName).toList();
        assertTrue(adminVisible.containsAll(List.of("CodeModules", "SystemInternals", "Zaken")));
    }

    @Test
    void transportSecurityFilterBlocksPlainHttpWhenRequireHttpsEnabledAndAllowsForwardedHttps() throws Exception {
        transportSecurityFilter.setRequireHttpsOverride(true);

        HttpRequest plainHttp = HttpRequest.newBuilder()
                .uri(baseUri.resolve("/"))
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                .build();
        HttpResponse<String> blocked = http.send(plainHttp, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertEquals(426, blocked.statusCode());

        HttpRequest proxiedHttps = HttpRequest.newBuilder()
                .uri(baseUri.resolve("/"))
                .header("X-Forwarded-Proto", "https")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody())
                .build();
        HttpResponse<String> allowed = http.send(proxiedHttps, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        assertEquals(200, allowed.statusCode());
        assertTrue(allowed.headers().firstValue("Strict-Transport-Security").isPresent());
    }

    @Test
    void securityPostureValidatorFlagsInsecureDevSettingsInProductionMode() {
        // Test profile has requireHttps=false, webdav=service-account, wopi=dev-users, filesystem state -> must fail in LaunchMode.NORMAL!
        List<String> prodViolations = postureValidator.evaluateViolations(LaunchMode.NORMAL, gatewayConfig, wopiConfig);
        assertFalse(prodViolations.isEmpty());
        assertTrue(prodViolations.stream().anyMatch(v -> v.contains("require-https")));
        assertTrue(prodViolations.stream().anyMatch(v -> v.contains("service-account")));
        assertTrue(prodViolations.stream().anyMatch(v -> v.contains("dev-users")));
        assertTrue(prodViolations.stream().anyMatch(v -> v.contains("gateway.state.backend")));
        assertTrue(prodViolations.stream().anyMatch(v -> v.contains("wopi.token-secret")));
        assertTrue(prodViolations.stream().anyMatch(v -> v.contains("wopi.oidc-issuer")));

        // In DEVELOPMENT and TEST modes, those dev relaxations are explicitly permitted
        assertTrue(postureValidator.evaluateViolations(LaunchMode.DEVELOPMENT, gatewayConfig, wopiConfig).isEmpty());
        assertTrue(postureValidator.evaluateViolations(LaunchMode.TEST, gatewayConfig, wopiConfig).isEmpty());
    }
}
