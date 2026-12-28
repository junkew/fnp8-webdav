package nl.ecm.gateway.protocol.odata;

import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;

import io.vertx.core.Vertx;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;

/**
 * Manages Microsoft Graph resumable {@code createUploadSession} chunked file uploads.
 *
 * <p>Validates sequential/ranged {@code Content-Range: bytes start-end/total} headers, bounds total
 * file size, writes chunks to a temporary file, and cleans up temp files on commit, cancel, or TTL
 * expiry.
 */
@ApplicationScoped
public class GraphUploadSessionStore {

    private static final Duration SESSION_TTL = Duration.ofMinutes(30);
    private static final int MAX_ACTIVE_SESSIONS = 256;

    public static final class UploadSession {
        private final String sessionId;
        private final String driveId;
        private final DavPath targetPath;
        private final String ownerUserId;
        private final String contentType;
        private final String conflictBehavior;
        private final Path tempFile;
        private final Instant expiresAt;
        private final ReentrantLock lock = new ReentrantLock();
        private long expectedTotalLength = -1L;
        private long bytesWritten;

        UploadSession(
                String sessionId,
                String driveId,
                DavPath targetPath,
                String ownerUserId,
                String contentType,
                String conflictBehavior,
                Path tempFile,
                Instant expiresAt
        ) {
            this.sessionId = sessionId;
            this.driveId = driveId;
            this.targetPath = targetPath;
            this.ownerUserId = ownerUserId;
            this.contentType = contentType;
            this.conflictBehavior = conflictBehavior;
            this.tempFile = tempFile;
            this.expiresAt = expiresAt;
        }

        public String sessionId() {
            return sessionId;
        }

        public String driveId() {
            return driveId;
        }

        public DavPath targetPath() {
            return targetPath;
        }

        public String ownerUserId() {
            return ownerUserId;
        }

        public String contentType() {
            return contentType;
        }

        public String conflictBehavior() {
            return conflictBehavior;
        }

        public Path tempFile() {
            return tempFile;
        }

        public Instant expiresAt() {
            return expiresAt;
        }

        public long expectedTotalLength() {
            return expectedTotalLength;
        }

        public long bytesWritten() {
            return bytesWritten;
        }
    }

    public record ChunkResult(boolean completed, long nextExpectedByte, long totalBytes) {
    }

    private final Vertx vertx;
    private final ConcurrentHashMap<String, UploadSession> sessions = new ConcurrentHashMap<>();

    @Inject
    public GraphUploadSessionStore(Vertx vertx) {
        this.vertx = vertx;
    }

    public UploadSession create(
            String driveId,
            DavPath targetPath,
            String ownerUserId,
            String contentType,
            String conflictBehavior
    ) {
        evictExpired();
        if (sessions.size() >= MAX_ACTIVE_SESSIONS) {
            throw new DavException(503, "Too many concurrent upload sessions; retry shortly.");
        }
        try {
            boolean posixSupported = java.nio.file.FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
            String tempPath = posixSupported
                    ? vertx.fileSystem().createTempFileBlocking("ecm-graph-upload-", ".part", "rw-------")
                    : vertx.fileSystem().createTempFileBlocking("ecm-graph-upload-", ".part");
            Path temp = Path.of(tempPath);
            String id = UUID.randomUUID().toString();
            UploadSession session = new UploadSession(
                    id,
                    driveId,
                    targetPath,
                    ownerUserId == null ? "" : ownerUserId,
                    contentType,
                    conflictBehavior == null ? "replace" : conflictBehavior,
                    temp,
                    Instant.now().plus(SESSION_TTL)
            );
            sessions.put(id, session);
            return session;
        } catch (RuntimeException e) {
            throw DavException.internalError("Failed initializing upload session", e);
        }
    }

    public Optional<UploadSession> find(String sessionId) {
        evictExpired();
        UploadSession s = sessions.get(sessionId);
        if (s == null || Instant.now().isAfter(s.expiresAt)) {
            if (s != null) {
                cancel(sessionId);
            }
            return Optional.empty();
        }
        return Optional.of(s);
    }

    public ChunkResult appendChunk(
            UploadSession session,
            long rangeStart,
            long rangeEnd,
            long totalLength,
            Path chunkFile,
            long maxAllowedBytes
    ) {
        if (totalLength <= 0 || totalLength > maxAllowedBytes) {
            throw new DavException(413, "Upload session size exceeds allowed limit of " + maxAllowedBytes + " bytes");
        }
        if (rangeStart < 0 || rangeEnd < rangeStart || rangeEnd >= totalLength) {
            throw new DavException(416, "Invalid Content-Range bounds");
        }
        long expectedChunkLen = (rangeEnd - rangeStart) + 1L;
        session.lock.lock();
        try {
            long actualChunkLen = Files.size(chunkFile);
            if (actualChunkLen != expectedChunkLen) {
                throw DavException.badRequest("Chunk body length (" + actualChunkLen
                        + ") does not match Content-Range length (" + expectedChunkLen + ")");
            }
            if (session.expectedTotalLength < 0) {
                session.expectedTotalLength = totalLength;
            } else if (session.expectedTotalLength != totalLength) {
                throw DavException.badRequest("Inconsistent total size in Content-Range header");
            }
            if (rangeStart != session.bytesWritten) {
                throw new DavException(416, "Expected sequential chunk starting at byte " + session.bytesWritten);
            }
            try (RandomAccessFile raf = new RandomAccessFile(session.tempFile.toFile(), "rw");
                 InputStream in = Files.newInputStream(chunkFile)) {
                raf.seek(rangeStart);
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (n > 0) {
                        raf.write(buf, 0, n);
                    }
                }
            }
            session.bytesWritten = rangeEnd + 1L;
            boolean done = session.bytesWritten >= session.expectedTotalLength;
            return new ChunkResult(done, session.bytesWritten, session.expectedTotalLength);
        } catch (IOException e) {
            throw DavException.internalError("Failed writing upload session chunk", e);
        } finally {
            session.lock.unlock();
        }
    }

    public void cancel(String sessionId) {
        UploadSession removed = sessions.remove(sessionId);
        if (removed != null) {
            deleteQuietly(removed.tempFile);
        }
    }

    public void complete(String sessionId) {
        cancel(sessionId);
    }

    private void evictExpired() {
        Instant now = Instant.now();
        for (UploadSession s : sessions.values()) {
            if (now.isAfter(s.expiresAt)) {
                cancel(s.sessionId);
            }
        }
    }

    private static void deleteQuietly(Path file) {
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (IOException ignored) {
            }
        }
    }

    @PreDestroy
    void cleanupAll() {
        for (String id : sessions.keySet()) {
            cancel(id);
        }
    }
}
