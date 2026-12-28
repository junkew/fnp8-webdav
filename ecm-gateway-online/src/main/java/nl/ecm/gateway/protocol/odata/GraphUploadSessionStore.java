package nl.ecm.gateway.protocol.odata;

import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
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
import nl.ecm.gateway.core.state.PostgresDataSourceProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Manages Microsoft Graph resumable {@code createUploadSession} chunked file uploads.
 *
 * <p>Automatically operates in <strong>multi-pod stateless PostgreSQL mode</strong>
 * ({@code ecm_upload_sessions} + {@code ecm_upload_session_chunks}) when PostgreSQL state is active
 * on OpenShift (so chunk 1 on Pod A and chunk 2 on Pod B work without sticky sessions or a shared
 * PVC), and falls back to local owner-only temp files in zero-DB development/test environments.
 */
@ApplicationScoped
public class GraphUploadSessionStore {

    private static final Logger LOG = LoggerFactory.getLogger(GraphUploadSessionStore.class);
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
        private long expectedTotalLength;
        private long bytesWritten;

        UploadSession(
                String sessionId,
                String driveId,
                DavPath targetPath,
                String ownerUserId,
                String contentType,
                String conflictBehavior,
                Path tempFile,
                Instant expiresAt,
                long expectedTotalLength,
                long bytesWritten
        ) {
            this.sessionId = sessionId;
            this.driveId = driveId;
            this.targetPath = targetPath;
            this.ownerUserId = ownerUserId;
            this.contentType = contentType;
            this.conflictBehavior = conflictBehavior;
            this.tempFile = tempFile;
            this.expiresAt = expiresAt;
            this.expectedTotalLength = expectedTotalLength;
            this.bytesWritten = bytesWritten;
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
    private final PostgresDataSourceProvider postgresProvider;
    private final ConcurrentHashMap<String, UploadSession> localSessions = new ConcurrentHashMap<>();

    @Inject
    public GraphUploadSessionStore(Vertx vertx, PostgresDataSourceProvider postgresProvider) {
        this.vertx = vertx;
        this.postgresProvider = postgresProvider;
    }

    public boolean isPostgresBacked() {
        return postgresProvider != null && postgresProvider.isPostgresStateActive();
    }

    public UploadSession create(
            String driveId,
            DavPath targetPath,
            String ownerUserId,
            String contentType,
            String conflictBehavior
    ) {
        String id = UUID.randomUUID().toString();
        String owner = ownerUserId == null ? "" : ownerUserId;
        String conflict = conflictBehavior == null ? "replace" : conflictBehavior;
        Instant expiresAt = Instant.now().plus(SESSION_TTL);

        if (isPostgresBacked()) {
            createInPostgres(id, driveId, targetPath, owner, contentType, conflict, expiresAt);
            return new UploadSession(id, driveId, targetPath, owner, contentType, conflict, null, expiresAt, -1L, 0L);
        }

        evictExpiredLocal();
        if (localSessions.size() >= MAX_ACTIVE_SESSIONS) {
            throw new DavException(503, "Too many concurrent upload sessions; retry shortly.");
        }
        Path temp = createTempFile();
        UploadSession session = new UploadSession(id, driveId, targetPath, owner, contentType, conflict, temp, expiresAt, -1L, 0L);
        localSessions.put(id, session);
        return session;
    }

    public Optional<UploadSession> find(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return Optional.empty();
        }
        if (isPostgresBacked()) {
            return findInPostgres(sessionId);
        }
        evictExpiredLocal();
        UploadSession s = localSessions.get(sessionId);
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
        long actualChunkLen;
        try {
            actualChunkLen = Files.size(chunkFile);
        } catch (IOException e) {
            throw DavException.internalError("Failed inspecting upload chunk size", e);
        }
        if (actualChunkLen != expectedChunkLen) {
            throw DavException.badRequest("Chunk body length (" + actualChunkLen
                    + ") does not match Content-Range length (" + expectedChunkLen + ")");
        }

        if (isPostgresBacked()) {
            return appendChunkInPostgres(session, rangeStart, rangeEnd, totalLength, chunkFile);
        }

        session.lock.lock();
        try {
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

    /**
     * Opens an {@link InputStream} over the completely assembled upload session payload.
     * In PostgreSQL mode, streams ordered chunks to a short-lived local assembly file that is
     * automatically deleted when the returned stream is closed.
     */
    public InputStream openAssembledContent(UploadSession session) throws IOException {
        if (!isPostgresBacked()) {
            return Files.newInputStream(session.tempFile());
        }
        Path assembled = createTempFile();
        try (Connection conn = postgresProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement(
                     "SELECT chunk_data FROM ecm_upload_session_chunks WHERE session_id = ? ORDER BY range_start ASC");
             OutputStream out = Files.newOutputStream(assembled)) {
            ps.setString(1, session.sessionId());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    try (InputStream chunkStream = rs.getBinaryStream(1)) {
                        if (chunkStream != null) {
                            chunkStream.transferTo(out);
                        }
                    }
                }
            }
        } catch (SQLException e) {
            deleteQuietly(assembled);
            throw new IOException("Failed assembling multi-pod upload session from PostgreSQL", e);
        }
        return new AutoDeletingFileInputStream(Files.newInputStream(assembled), assembled);
    }

    public void cancel(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return;
        }
        if (isPostgresBacked()) {
            try (Connection conn = postgresProvider.getConnection();
                 PreparedStatement ps = conn.prepareStatement("DELETE FROM ecm_upload_sessions WHERE session_id = ?")) {
                ps.setString(1, sessionId);
                ps.executeUpdate();
            } catch (SQLException e) {
                LOG.warn("Failed deleting upload session {} from PostgreSQL: {}", sessionId, e.getMessage());
            }
            return;
        }
        UploadSession removed = localSessions.remove(sessionId);
        if (removed != null) {
            deleteQuietly(removed.tempFile);
        }
    }

    public void complete(String sessionId) {
        cancel(sessionId);
    }

    private void createInPostgres(
            String id,
            String driveId,
            DavPath targetPath,
            String owner,
            String contentType,
            String conflictBehavior,
            Instant expiresAt
    ) {
        try (Connection conn = postgresProvider.getConnection()) {
            try (PreparedStatement purge = conn.prepareStatement("DELETE FROM ecm_upload_sessions WHERE expires_at < NOW()")) {
                purge.executeUpdate();
            }
            try (PreparedStatement ps = conn.prepareStatement("""
                    INSERT INTO ecm_upload_sessions
                        (session_id, drive_id, target_path, owner_user, content_type, conflict_behavior,
                         expected_total_length, bytes_written, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, -1, 0, ?)
                    """)) {
                ps.setString(1, id);
                ps.setString(2, driveId);
                ps.setString(3, targetPath.value());
                ps.setString(4, owner);
                ps.setString(5, contentType);
                ps.setString(6, conflictBehavior);
                ps.setTimestamp(7, Timestamp.from(expiresAt));
                ps.executeUpdate();
            }
        } catch (SQLException e) {
            throw DavException.internalError("Failed creating multi-pod upload session in PostgreSQL", e);
        }
    }

    private Optional<UploadSession> findInPostgres(String sessionId) {
        try (Connection conn = postgresProvider.getConnection();
             PreparedStatement ps = conn.prepareStatement("""
                     SELECT session_id, drive_id, target_path, owner_user, content_type, conflict_behavior,
                            expected_total_length, bytes_written, expires_at
                     FROM ecm_upload_sessions
                     WHERE session_id = ? AND expires_at > NOW()
                     """)) {
            ps.setString(1, sessionId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return Optional.empty();
                }
                return Optional.of(new UploadSession(
                        rs.getString(1),
                        rs.getString(2),
                        DavPath.of(rs.getString(3)),
                        rs.getString(4),
                        rs.getString(5),
                        rs.getString(6),
                        null,
                        rs.getTimestamp(9).toInstant(),
                        rs.getLong(7),
                        rs.getLong(8)
                ));
            }
        } catch (SQLException e) {
            throw DavException.internalError("Failed reading upload session from PostgreSQL", e);
        }
    }

    private ChunkResult appendChunkInPostgres(
            UploadSession session,
            long rangeStart,
            long rangeEnd,
            long totalLength,
            Path chunkFile
    ) {
        try (Connection conn = postgresProvider.getConnection()) {
            boolean prevAuto = conn.getAutoCommit();
            conn.setAutoCommit(false);
            try {
                long dbExpected;
                long dbWritten;
                try (PreparedStatement lockRow = conn.prepareStatement(
                        "SELECT expected_total_length, bytes_written FROM ecm_upload_sessions "
                                + "WHERE session_id = ? AND expires_at > NOW() FOR UPDATE")) {
                    lockRow.setString(1, session.sessionId());
                    try (ResultSet rs = lockRow.executeQuery()) {
                        if (!rs.next()) {
                            throw DavException.notFound("Upload session expired or not found: " + session.sessionId());
                        }
                        dbExpected = rs.getLong(1);
                        dbWritten = rs.getLong(2);
                    }
                }
                if (dbExpected >= 0 && dbExpected != totalLength) {
                    throw DavException.badRequest("Inconsistent total size in Content-Range header");
                }
                if (rangeStart != dbWritten) {
                    throw new DavException(416, "Expected sequential chunk starting at byte " + dbWritten);
                }

                byte[] chunkBytes = Files.readAllBytes(chunkFile);
                try (PreparedStatement ins = conn.prepareStatement("""
                        INSERT INTO ecm_upload_session_chunks (session_id, range_start, range_end, chunk_data)
                        VALUES (?, ?, ?, ?)
                        ON CONFLICT (session_id, range_start) DO UPDATE
                        SET range_end = EXCLUDED.range_end, chunk_data = EXCLUDED.chunk_data
                        """)) {
                    ins.setString(1, session.sessionId());
                    ins.setLong(2, rangeStart);
                    ins.setLong(3, rangeEnd);
                    ins.setBytes(4, chunkBytes);
                    ins.executeUpdate();
                }

                long nextWritten = rangeEnd + 1L;
                try (PreparedStatement upd = conn.prepareStatement(
                        "UPDATE ecm_upload_sessions SET expected_total_length = ?, bytes_written = ? WHERE session_id = ?")) {
                    upd.setLong(1, totalLength);
                    upd.setLong(2, nextWritten);
                    upd.setString(3, session.sessionId());
                    upd.executeUpdate();
                }

                conn.commit();
                session.expectedTotalLength = totalLength;
                session.bytesWritten = nextWritten;
                return new ChunkResult(nextWritten >= totalLength, nextWritten, totalLength);
            } catch (DavException de) {
                conn.rollback();
                throw de;
            } catch (Exception e) {
                conn.rollback();
                throw DavException.internalError("Failed storing multi-pod upload chunk in PostgreSQL", e);
            } finally {
                conn.setAutoCommit(prevAuto);
            }
        } catch (SQLException e) {
            throw DavException.internalError("Failed connecting to PostgreSQL for upload chunk", e);
        }
    }

    private Path createTempFile() {
        try {
            boolean posixSupported = FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
            String tempPath = posixSupported
                    ? vertx.fileSystem().createTempFileBlocking("ecm-graph-upload-", ".part", "rw-------")
                    : vertx.fileSystem().createTempFileBlocking("ecm-graph-upload-", ".part");
            return Path.of(tempPath);
        } catch (RuntimeException e) {
            throw DavException.internalError("Failed creating temporary upload file", e);
        }
    }

    private void evictExpiredLocal() {
        Instant now = Instant.now();
        for (UploadSession s : localSessions.values()) {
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
        for (String id : localSessions.keySet()) {
            UploadSession removed = localSessions.remove(id);
            if (removed != null) {
                deleteQuietly(removed.tempFile);
            }
        }
    }

    private static final class AutoDeletingFileInputStream extends FilterInputStream {
        private final Path file;

        AutoDeletingFileInputStream(InputStream in, Path file) {
            super(in);
            this.file = file;
        }

        @Override
        public void close() throws IOException {
            try {
                super.close();
            } finally {
                deleteQuietly(file);
            }
        }
    }
}
