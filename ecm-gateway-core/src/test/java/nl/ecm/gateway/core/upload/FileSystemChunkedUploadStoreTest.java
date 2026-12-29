package nl.ecm.gateway.core.upload;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HexFormat;
import java.util.List;

import nl.ecm.gateway.core.domain.DavException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FileSystemChunkedUploadStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void outOfOrderChunksAssembleLexicographicallyAndCleanUpOnCommit() throws Exception {
        Path stagingDir = tempDir.resolve("staging");
        FileSystemChunkedUploadStore store = new FileSystemChunkedUploadStore(
                stagingDir, 1024L, 10_000L, Duration.ofMinutes(30), 5);

        byte[] p1 = "PART-ONE-".getBytes(StandardCharsets.UTF_8);
        byte[] p2 = "PART-TWO-".getBytes(StandardCharsets.UTF_8);
        byte[] p3 = "PART-THREE".getBytes(StandardCharsets.UTF_8);
        byte[] expected = "PART-ONE-PART-TWO-PART-THREE".getBytes(StandardCharsets.UTF_8);
        String expectedSha256 = "SHA256:" + sha256(expected);

        ChunkTransfer tx = store.createTransfer("alice@corp.nl", "tx-001", expected.length, expectedSha256, "text/plain");
        assertEquals("tx-001", tx.transferId());

        // Upload out of order
        assertTrue(store.putChunk("alice@corp.nl", "tx-001", "00003", writeTemp("c3", p3)).created());
        assertTrue(store.putChunk("alice@corp.nl", "tx-001", "00001", writeTemp("c1", p1)).created());
        assertTrue(store.putChunk("alice@corp.nl", "tx-001", "00002", writeTemp("c2-old", "WRONG".getBytes(StandardCharsets.UTF_8))).created());
        // Retry overwrite chunk 00002 idempotently
        assertFalse(store.putChunk("alice@corp.nl", "tx-001", "00002", writeTemp("c2", p2)).created());

        List<UploadedChunk> chunks = store.listChunks("alice@corp.nl", "tx-001");
        assertEquals(List.of("00001", "00002", "00003"), chunks.stream().map(UploadedChunk::name).toList());
        assertEquals(p1.length, chunks.get(0).sizeBytes());
        assertEquals(p2.length, chunks.get(1).sizeBytes());
        assertEquals(p3.length, chunks.get(2).sizeBytes());

        byte[] assembledBytes;
        try (AssembledUpload assembled = store.openForAssembly("alice@corp.nl", "tx-001", -1L, null, null)) {
            assertEquals(expected.length, assembled.totalBytes());
            assertEquals(3, assembled.chunkCount());
            assertEquals("text/plain", assembled.contentType());
            assembledBytes = assembled.contentStream().readAllBytes();
            assembled.markCommitted();
        }

        assertArrayEquals(expected, assembledBytes);
        assertTrue(store.findTransfer("alice@corp.nl", "tx-001").isEmpty());
    }

    @Test
    void failedAssemblyPreservesChunksAndReleasesAssemblyLockForRetry() throws Exception {
        FileSystemChunkedUploadStore store = new FileSystemChunkedUploadStore(
                tempDir.resolve("staging"), 1024L, 10_000L, Duration.ofMinutes(30), 5);

        byte[] good = "hello-world".getBytes(StandardCharsets.UTF_8);
        store.createTransfer("jdoe", "tx-retry", good.length, "SHA256:" + sha256(good), null);
        store.putChunk("jdoe", "tx-retry", "00001", writeTemp("r1", "hello-".getBytes(StandardCharsets.UTF_8)));

        // Premature assembly fails on total length mismatch and preserves chunks
        DavException sizeErr = assertThrows(DavException.class,
                () -> store.openForAssembly("jdoe", "tx-retry", -1L, null, null));
        assertEquals(400, sizeErr.statusCode());
        assertEquals(1, store.listChunks("jdoe", "tx-retry").size());

        // Bad second chunk triggers checksum mismatch and preserves chunks
        store.putChunk("jdoe", "tx-retry", "00002", writeTemp("r2-bad", "WRONG".getBytes(StandardCharsets.UTF_8)));
        DavException hashErr = assertThrows(DavException.class,
                () -> store.openForAssembly("jdoe", "tx-retry", -1L, null, null));
        assertEquals(400, hashErr.statusCode());

        // Replace corrupt chunk and retry -> succeeds; test concurrent assembly lock as well
        store.putChunk("jdoe", "tx-retry", "00002", writeTemp("r2-good", "world".getBytes(StandardCharsets.UTF_8)));
        try (AssembledUpload first = store.openForAssembly("jdoe", "tx-retry", -1L, null, null)) {
            DavException conflict = assertThrows(DavException.class,
                    () -> store.openForAssembly("jdoe", "tx-retry", -1L, null, null));
            assertEquals(409, conflict.statusCode());
            // Close without markCommitted() -> simulates backend failure
        }

        // Retry after simulated backend failure works cleanly because chunks & lock were handled safely
        try (AssembledUpload retry = store.openForAssembly("jdoe", "tx-retry", -1L, null, null)) {
            assertArrayEquals(good, retry.contentStream().readAllBytes());
            retry.markCommitted();
        }
        assertTrue(store.findTransfer("jdoe", "tx-retry").isEmpty());
    }

    @Test
    void enforcesUserIsolationQuotasValidationAndExpiryPurge() throws Exception {
        FileSystemChunkedUploadStore store = new FileSystemChunkedUploadStore(
                tempDir.resolve("staging"), 16L, 32L, Duration.ofMillis(40), 1);

        // Path traversal / invalid IDs rejected
        assertEquals(400, assertThrows(DavException.class,
                () -> store.createTransfer("alice", "../escape", -1L, null, null)).statusCode());
        assertEquals(400, assertThrows(DavException.class,
                () -> FileSystemChunkedUploadStore.validateChunkName(".file")).statusCode());
        assertEquals(400, assertThrows(DavException.class,
                () -> FileSystemChunkedUploadStore.validateChunkName("_meta.json")).statusCode());

        // Declared total size > maxTotalBytes fails fast with 413
        assertEquals(413, assertThrows(DavException.class,
                () -> store.createTransfer("alice", "too-big", 100L, null, null)).statusCode());

        // User isolation + per-user active transfer cap
        store.createTransfer("alice", "tx-a", -1L, null, null);
        assertEquals(503, assertThrows(DavException.class,
                () -> store.createTransfer("alice", "tx-a2", -1L, null, null)).statusCode());
        assertTrue(store.findTransfer("bob", "tx-a").isEmpty());

        // Chunk > maxChunkBytes fails with 413
        Path oversized = writeTemp("big", new byte[20]);
        assertEquals(413, assertThrows(DavException.class,
                () -> store.putChunk("alice", "tx-a", "00001", oversized)).statusCode());

        // Wait past short TTL and purge
        Thread.sleep(80L);
        int purged = store.purgeExpired();
        assertEquals(1, purged);
        assertTrue(store.findTransfer("alice", "tx-a").isEmpty());
    }

    private Path writeTemp(String name, byte[] content) throws Exception {
        Path p = tempDir.resolve(name + ".bin");
        Files.write(p, content);
        return p;
    }

    private static String sha256(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(md.digest(data));
    }
}
