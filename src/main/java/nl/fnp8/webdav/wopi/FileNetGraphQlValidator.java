package nl.fnp8.webdav.wopi;

import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

import io.vertx.core.json.JsonObject;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.fnp8.webdav.backend.filenet.FileNetExecutionBridge;
import nl.fnp8.webdav.spi.DavPath;

/**
 * Calls FileNet Content Services GraphQL ({@code graphql-oidc} / {@code content-services-graphql})
 * using the logged-in Keycloak user's Bearer token to validate live ACCE metadata and per-user
 * FileNet ACL permissions.
 */
@ApplicationScoped
public class FileNetGraphQlValidator {

    private static final String DOCUMENT_QUERY = """
            query ValidateDocument($os: String!, $identifier: String!) {
              document(repositoryIdentifier: $os, identifier: $identifier) {
                id
                name
                mimeType
                majorVersionNumber
                minorVersionNumber
                versionStatus
                contentSize
                creator
                lastModifier
                isReserved
                permissions {
                  granteeName
                  accessMask
                  accessType
                }
              }
            }
            """;

    @Inject
    WopiConfig wopiConfig;

    @Inject
    WopiOidcService oidcService;

    @Inject
    FileNetExecutionBridge fileNetBridge;

    public JsonObject validateDocument(DavPath path, String keycloakAccessToken) {
        String objectStore = fileNetBridge.environmentConfig().objectStoreName();
        String endpoint = wopiConfig.graphqlUrl();

        JsonObject payload = new JsonObject()
                .put("query", DOCUMENT_QUERY)
                .put("variables", new JsonObject()
                        .put("os", objectStore)
                        .put("identifier", path.value()));

        JsonObject result = new JsonObject()
                .put("endpoint", endpoint)
                .put("objectStore", objectStore)
                .put("path", path.value())
                .put("hasKeycloakBearerToken", keycloakAccessToken != null && !keycloakAccessToken.isBlank());

        try {
            HttpRequest.Builder req = HttpRequest.newBuilder()
                    .uri(URI.create(endpoint))
                    .timeout(Duration.ofSeconds(8))
                    .header("Content-Type", "application/json")
                    .header("Accept", "application/json");
            if (keycloakAccessToken != null && !keycloakAccessToken.isBlank()) {
                req.header("Authorization", "Bearer " + keycloakAccessToken);
            }

            HttpResponse<String> res = oidcService.client().send(
                    req.POST(HttpRequest.BodyPublishers.ofString(payload.encode(), StandardCharsets.UTF_8)).build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)
            );
            result.put("httpStatus", res.statusCode());
            if (res.statusCode() == 200 && res.body() != null && res.body().trim().startsWith("{")) {
                result.put("graphql", new JsonObject(res.body()));
            } else {
                String snippet = res.body() == null ? "" : res.body().substring(0, Math.min(res.body().length(), 400));
                result.put("bodySnippet", snippet);
                if (res.statusCode() == 503) {
                    result.put("hint", "Content Services GraphQL pod lijkt in MicroShift niet actief of op een ander pad bereikbaar (HTTP 503).");
                }
            }
        } catch (Exception e) {
            result.put("httpStatus", 0);
            result.put("error", e.getMessage());
        }
        return result;
    }
}
