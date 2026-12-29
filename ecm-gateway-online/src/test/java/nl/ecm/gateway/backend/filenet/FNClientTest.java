package nl.ecm.gateway.backend.filenet;

import java.time.Instant;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import javax.security.auth.Subject;

import com.filenet.api.authentication.Credentials;
import com.filenet.api.authentication.OpenTokenCredentials;
import com.filenet.api.collection.EngineCollection;
import com.filenet.api.core.Connection;
import com.filenet.api.exception.EngineRuntimeException;
import com.filenet.api.exception.ExceptionCode;
import com.filenet.api.property.PropertyFilter;
import com.filenet.api.util.Id;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FNClientTest {

    @Test
    void connectionIsCachedPerUriAndClearedOnReset() {
        FNClient client = new FNClient(null);
        String uri1 = "https://cpe-a.example.invalid/wsi/FNCEWS40MTOM/";
        String uri2 = "https://cpe-b.example.invalid/wsi/FNCEWS40MTOM/";

        Connection first = client.getConnection(uri1);
        Connection second = client.getConnection(uri1);
        Connection other = client.getConnection(uri2);

        assertSame(first, second);
        assertNotEquals(first, other);
        assertEquals(2, client.connectionCacheSize());

        client.clearCaches();
        assertEquals(0, client.connectionCacheSize());
        assertEquals(0, client.subjectCacheSize());
    }

    @Test
    void subjectCacheKeyHashesSecretAndDistinguishesDimensions() {
        String secret = "super-secret-password-123";
        String key1 = FNClient.buildSubjectCacheKey("https://cpe/wsi", "basic", "FileNetP8WSI", "alice", secret);
        String key2 = FNClient.buildSubjectCacheKey("https://cpe/wsi", "basic", "FileNetP8WSI", "alice", secret);
        String keyDiffSecret = FNClient.buildSubjectCacheKey("https://cpe/wsi", "basic", "FileNetP8WSI", "alice", "other");
        String keyDiffUser = FNClient.buildSubjectCacheKey("https://cpe/wsi", "basic", "FileNetP8WSI", "bob", secret);
        String keyDiffMode = FNClient.buildSubjectCacheKey("https://cpe/wsi", "oidc", "FileNetP8WSI", "alice", secret);

        assertEquals(key1, key2);
        assertFalse(key1.contains(secret), "Cache key must never contain plaintext secret");
        assertNotEquals(key1, keyDiffSecret);
        assertNotEquals(key1, keyDiffUser);
        assertNotEquals(key1, keyDiffMode);
    }

    @Test
    void propertyFilterPresetsAreConfigured() {
        PropertyFilter nav = FNClient.folderNavigationFilter();
        PropertyFilter del = FNClient.documentDeleteFilter();
        PropertyFilter title = FNClient.documentTitleFilter();
        PropertyFilter rcr = FNClient.rcrLookupFilter();

        assertEquals(0, nav.getMaxRecursion());
        assertEquals(3, nav.getIncludeProperties().length);
        assertEquals(1, del.getMaxRecursion());
        assertEquals(3, del.getIncludeProperties().length);
        assertEquals(0, title.getMaxRecursion());
        assertEquals(2, title.getIncludeProperties().length);
        assertEquals(1, rcr.getMaxRecursion());
        assertEquals(3, rcr.getIncludeProperties().length);
    }

    @Test
    void engineCollectionHelpersFilterByTypeAndHandleNull() {
        assertTrue(FNClient.toList(null, String.class).isEmpty());
        assertEquals(0L, FNClient.stream(null, String.class).count());

        EngineCollection mixed = new EngineCollection() {
            private static final long serialVersionUID = 1L;
            private final List<Object> items = List.of("alpha", 42, "beta");

            @Override
            public boolean isEmpty() {
                return items.isEmpty();
            }

            @Override
            public Iterator<?> iterator() {
                return items.iterator();
            }
        };

        assertEquals(List.of("alpha", "beta"), FNClient.toList(mixed, String.class));
        assertEquals(List.of(42), FNClient.stream(mixed, Integer.class).toList());
    }

    @Test
    void escapeSqlLiteralDoublesSingleQuotes() {
        assertEquals("", FNClient.escapeSqlLiteral(null));
        assertEquals("O''Brien''s Report.pdf", FNClient.escapeSqlLiteral("O'Brien's Report.pdf"));
    }

    @Test
    void exceptionMappingAndPredicatesHandleFileNetCodes() {
        EngineRuntimeException notFound = new EngineRuntimeException(ExceptionCode.E_OBJECT_NOT_FOUND);
        EngineRuntimeException unauth = new EngineRuntimeException(ExceptionCode.E_NOT_AUTHENTICATED);
        EngineRuntimeException denied = new EngineRuntimeException(ExceptionCode.E_ACCESS_DENIED);
        EngineRuntimeException conflict = new EngineRuntimeException(ExceptionCode.E_NOT_UNIQUE);

        assertTrue(FNClient.isNotFound(notFound));
        assertFalse(FNClient.isNotFound(unauth));
        assertTrue(FNClient.isNotAuthenticated(unauth));
        assertEquals(404, FNClient.mapFileNetException(notFound).statusCode());
        assertEquals(401, FNClient.mapFileNetException(unauth).statusCode());
        assertEquals(403, FNClient.mapFileNetException(denied).statusCode());
        assertEquals(409, FNClient.mapFileNetException(conflict).statusCode());

        DavException existing = DavException.forbidden("already mapped");
        assertSame(existing, FNClient.mapFileNetException(existing));
    }

    @Test
    void oidcTokenSubjectCarriesOpenTokenCredentials() throws Exception {
        FNClient client = new FNClient(null);
        GatewayPrincipal oidcPrincipal = GatewayPrincipal.oidc("alice", "Alice", Set.of("USER"), Set.of(), "jwt.token.value");

        assertTrue(client.shouldPropagateOidcToken(oidcPrincipal));
        OpenTokenCredentials creds = client.createOidcTokenCredentials(oidcPrincipal);
        assertEquals("alice", creds.getUsername());
        assertEquals("jwt.token.value", creds.getToken());

        // Verify JACE Credentials.getCurrent() resolves OpenTokenCredentials directly (required by WSI ClientOperation)
        Credentials activeInside = creds.doAs(Credentials::getCurrent);
        assertTrue(activeInside instanceof OpenTokenCredentials);
        assertEquals("jwt.token.value", ((OpenTokenCredentials) activeInside).getToken());

        Subject subject = client.createOidcTokenSubject(oidcPrincipal);
        assertNotNull(subject);
        assertFalse(subject.getPrivateCredentials(OpenTokenCredentials.class).isEmpty());
    }

    @Test
    void folderAndNodeCachesIsolatePrincipalsAndInvalidateTrees() {
        FNClient client = new FNClient(null);
        GatewayPrincipal alice = GatewayPrincipal.basic("alice", "pw1");
        GatewayPrincipal bob = GatewayPrincipal.basic("bob", "pw2");
        Id folderId = Id.createId();
        DavPath folderPath = DavPath.of("/docs");
        DavPath docPath = DavPath.of("/docs/report.txt");
        DavDocument doc = new DavDocument(
                docPath, Id.createId().toString(), "report.txt", "text/plain", 12L,
                Instant.now(), Instant.now(), "\"etag\"", "1.0", false, Map.of()
        );

        client.putCachedFolderId(alice, "/docs", folderId);
        client.putCachedNode(alice, docPath, doc);

        assertEquals(folderId, client.getCachedFolderId(alice, "/docs").orElseThrow());
        assertTrue(client.getCachedFolderId(bob, "/docs").isEmpty(), "Folder cache must isolate principals");
        assertEquals(doc, client.getCachedNode(alice, docPath).orElseThrow());
        assertTrue(client.getCachedNode(bob, docPath).isEmpty(), "Node cache must isolate principals");

        client.invalidatePath(folderPath, "/docs");
        assertTrue(client.getCachedFolderId(alice, "/docs").isEmpty());
        assertTrue(client.getCachedNode(alice, docPath).isEmpty(), "Invalidating parent folder must clear child nodes");
    }

    @Test
    void cachesIsolateDifferentBasicPasswordsAndRootInvalidationClearsAll() {
        FNClient client = new FNClient(null);
        GatewayPrincipal aliceGood = GatewayPrincipal.basic("alice", "correct-password");
        GatewayPrincipal aliceWrong = GatewayPrincipal.basic("alice", "wrong-password");
        Id folderId = Id.createId();
        DavPath docPath = DavPath.of("/docs/secret.txt");
        DavDocument doc = new DavDocument(
                docPath, Id.createId().toString(), "secret.txt", "text/plain", 6L,
                Instant.now(), Instant.now(), "\"etag\"", "1.0", false, Map.of()
        );

        client.putCachedFolderId(aliceGood, "/docs", folderId);
        client.putCachedNode(aliceGood, docPath, doc);

        assertTrue(client.getCachedFolderId(aliceGood, "/docs").isPresent());
        assertTrue(client.getCachedNode(aliceGood, docPath).isPresent());
        assertTrue(client.getCachedFolderId(aliceWrong, "/docs").isEmpty(),
                "Basic-passthrough cache must never serve another password's cached folderId");
        assertTrue(client.getCachedNode(aliceWrong, docPath).isEmpty(),
                "Basic-passthrough cache must never serve another password's cached node");

        // Invalidating ROOT must clear all cached subpaths
        client.invalidatePath(DavPath.ROOT, "/");
        assertTrue(client.getCachedFolderId(aliceGood, "/docs").isEmpty());
        assertTrue(client.getCachedNode(aliceGood, docPath).isEmpty());

        // Path mapping round-trip
        assertEquals("/docs/secret.txt", client.toFileNetPath(docPath));
        assertEquals(docPath, client.fromFileNetPath("/docs/secret.txt").orElseThrow());
    }
}
