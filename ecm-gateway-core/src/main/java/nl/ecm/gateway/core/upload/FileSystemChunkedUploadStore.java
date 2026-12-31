package nl.ecm.gateway.core.upload;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.node.ObjectNode;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.json.CoreJson;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Plain-Java filesystem (local dev or shared OpenShift RWX PVC) implementation of
 * {@link ChunkedUploadStore}.
 *
 * <p>Design highlights:
 * <ul>
 *   <li>Per-user isolated buckets keyed by SHA-256 hash of the normalized owner userId so usernames
 *       with emails, backslashes, or case differences never collide or escape the staging root.</li>
 *   <li>Atomic same-mount chunk writes ({@code .part} -> final name) so parallel chunk {@code PUT}s
 *       and concurrent {@code PROPFIND}s never observe half-written chunks.</li>
 *   <li>Cross-pod lockfile ({@code _assembling.lock}) created with {@code CREATE_NEW} so concurrent
 *       {@code MOVE /.file} retries across OpenShift pods sharing an RWX PVC never double-commit.</li>
 *   <li>Zero-copy sequential streaming ({@link LazyChunkSequenceInputStream}) opening only one chunk
 *       file descriptor at a time — constant memory and zero duplicate full-file staging on disk.</li>
 * </ul>
 */
public class FileSystemChunkedUploadStore implements ChunkedUploadStore {

    private static final Logger LOG = LoggerFactory.getLogger(FileSystemChunkedUploadStore.class);
    private static final String META_FILE = "_meta.json";
    private static final String LOCK_FILE = "_assembling.lock";
    private static final String CHUNKS_DIR = "chunks";
    private static final Duration STALE_ASSEMBLY_LOCK_TTL = Duration.ofMinutes(30);
    private static final Duration META_REFRESH_MIN_INTERVAL = Duration.ofSeconds(60);
    private static final int STREAM_BUFFER_BYTES = 64 * 1024;

    private static final Pattern SAFE_TRANSFER_ID = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$");
    private static final Pattern SAFE_CHUNK_NAME = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$");

    private final Path stagingRoot;
    private final long maxChunkBytes;
    private final long maxTotalBytes;
    private final Duration transferTtl;
    private final int maxActivePerUser;

    public FileSystemChunkedUploadStore(GatewayConfig config) {
        GatewayConfig.ChunkedUploadConfig cfg = config != null && config.webdav() != null
                ? config.webdav().chunkedUploads()
                : null;
        String dir = cfg != null && cfg.stagingDir() != null && !cfg.stagingDir().isBlank()
                ? cfg.stagingDir().trim()
                : "./sandbox-state/uploads";
        this.stagingRoot = Path.of(dir).toAbsolutePath().normalize();
        this.maxChunkBytes = cfg != null && cfg.maxChunkBytes() > 0L ? cfg.maxChunkBytes() : 100L * 1024L * 1024L;
        this.maxTotalBytes = cfg != null && cfg.maxTotalBytes() > 0L ? cfg.maxTotalBytes() : 5L * 1024L * 1024L * 1024L;
        this.transferTtl = Duration.ofMinutes(cfg != null && cfg.ttlMinutes() > 0 ? cfg.ttlMinutes() : 120);
        this.maxActivePerUser = cfg != null && cfg.maxActivePerUser() > 0 ? cfg.maxActivePerUser() : 10;
    }

    public FileSystemChunkedUploadStore(
            Path stagingRoot,
            long maxChunkBytes,
            long maxTotalBytes,
            Duration transferTtl,
            int maxActivePerUser
    ) {
        this.stagingRoot = stagingRoot.toAbsolutePath().normalize();
        this.maxChunkBytes = Math.max(1L, maxChunkBytes);
        this.maxTotalBytes = Math.max(this.maxChunkBytes, maxTotalBytes);
        this.transferTtl = transferTtl == null || transferTtl.isNegative() || transferTtl.isZero()
                ? Duration.ofHours(2)
                : transferTtl;
        this.maxActivePerUser = Math.max(1, maxActivePerUser);
    }

    public Path stagingRoot() {
        return stagingRoot;
    }

    public long maxChunkBytes() {
        return maxChunkBytes;
    }

    public long maxTotalBytes() {
        return maxTotalBytes;
    }

    @Override
    public ChunkTransfer createTransfer(
            String ownerUserId,
            String transferId,
            long expectedTotalLength,
            String expectedChecksum,
            String contentType
    ) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        if (expectedTotalLength > maxTotalBytes) {
            throw new DavException(413,
                    "Declared upload size (" + expectedTotalLength + " bytes) exceeds maximum allowed total size ("
                            + maxTotalBytes + " bytes)");
        }
        String normalizedChecksum = normalizeChecksumSpec(expectedChecksum);

        Path userDir = resolveUserDir(normalizedOwner);
        Path transferDir = resolveTransferDir(userDir, safeTransferId);

        purgeExpiredForUser(userDir);

        if (Files.exists(transferDir)) {
            Optional<ChunkTransfer> existing = readMetadata(transferDir, normalizedOwner);
            if (existing.isPresent() && !existing.get().isExpired(Instant.now())) {
                throw DavException.methodNotAllowed("Chunk upload transfer already exists: " + safeTransferId);
            }
            deleteDirectoryQuietly(transferDir);
        }

        int activeCount = countActiveTransfers(userDir, normalizedOwner);
        if (activeCount >= maxActivePerUser) {
            throw new DavException(503,
                    "Maximum active chunked uploads (" + maxActivePerUser + ") reached for user; finish or DELETE an existing upload first.");
        }

        Instant now = Instant.now();
        ChunkTransfer transfer = new ChunkTransfer(
                safeTransferId,
                normalizedOwner,
                expectedTotalLength,
                normalizedChecksum,
                blankToNull(contentType),
                now,
                now,
                now.plus(transferTtl)
        );
        try {
            Files.createDirectories(transferDir.resolve(CHUNKS_DIR));
            writeMetadata(transferDir, transfer);
            return transfer;
        } catch (IOException e) {
            deleteDirectoryQuietly(transferDir);
            throw DavException.internalError("Failed creating chunk upload staging directory", e);
        }
    }

    @Override
    public Optional<ChunkTransfer> findTransfer(String ownerUserId, String transferId) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        Path transferDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId);
        if (!Files.isDirectory(transferDir)) {
            return Optional.empty();
        }
        Optional<ChunkTransfer> meta = readMetadata(transferDir, normalizedOwner);
        if (meta.isEmpty()) {
            return Optional.empty();
        }
        if (meta.get().isExpired(Instant.now()) && !isActivelyAssembling(transferDir)) {
            deleteDirectoryQuietly(transferDir);
            return Optional.empty();
        }
        return meta;
    }

    @Override
    public List<ChunkTransfer> listTransfers(String ownerUserId) {
        String normalizedOwner = requireOwner(ownerUserId);
        Path userDir = resolveUserDir(normalizedOwner);
        if (!Files.isDirectory(userDir)) {
            return List.of();
        }
        Instant now = Instant.now();
        List<ChunkTransfer> out = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(userDir)) {
            for (Path entry : ds) {
                if (!Files.isDirectory(entry)) {
                    continue;
                }
                Optional<ChunkTransfer> meta = readMetadata(entry, normalizedOwner);
                if (meta.isEmpty()) {
                    continue;
                }
                if (meta.get().isExpired(now) && !isActivelyAssembling(entry)) {
                    deleteDirectoryQuietly(entry);
                } else {
                    out.add(meta.get());
                }
            }
        } catch (IOException e) {
            throw DavException.internalError("Failed listing chunk upload transfers", e);
        }
        out.sort(Comparator.comparing(ChunkTransfer::transferId));
        return List.copyOf(out);
    }

    @Override
    public Optional<PreparedChunkPart> prepareDirectChunkPart(
            String ownerUserId,
            String transferId,
            String chunkName,
            long declaredContentLength
    ) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        String safeChunkName = validateChunkName(chunkName);

        Path transferDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId);
        ChunkTransfer transfer = findTransfer(normalizedOwner, safeTransferId)
                .orElseThrow(() -> DavException.notFound("Chunk upload transfer not found or expired: " + safeTransferId));

        if (isActivelyAssembling(transferDir)) {
            throw DavException.conflict("Transfer '" + safeTransferId + "' is currently being assembled");
        }

        Path chunksDir = transferDir.resolve(CHUNKS_DIR);
        long existingOtherBytes = sumChunkBytesExcluding(chunksDir, safeChunkName);
        long remainingByMaxTotal = Math.max(0L, maxTotalBytes - existingOtherBytes);
        long effectiveMaxBytes = Math.min(maxChunkBytes, remainingByMaxTotal);
        if (transfer.expectedTotalLength() >= 0L) {
            long remainingByExpected = Math.max(0L, transfer.expectedTotalLength() - existingOtherBytes);
            effectiveMaxBytes = Math.min(effectiveMaxBytes, remainingByExpected);
        }

        if (declaredContentLength >= 0L) {
            if (declaredContentLength > maxChunkBytes) {
                throw new DavException(413,
                        "Chunk size (" + declaredContentLength + " bytes) exceeds maximum allowed chunk size ("
                                + maxChunkBytes + " bytes)");
            }
            long projectedTotal = existingOtherBytes + declaredContentLength;
            if (projectedTotal > maxTotalBytes) {
                throw new DavException(413,
                        "Total staged upload size (" + projectedTotal + " bytes) exceeds maximum allowed size ("
                                + maxTotalBytes + " bytes)");
            }
            if (transfer.expectedTotalLength() >= 0L && projectedTotal > transfer.expectedTotalLength()) {
                throw new DavException(413,
                        "Total staged upload size (" + projectedTotal + " bytes) exceeds declared total length ("
                                + transfer.expectedTotalLength() + " bytes)");
            }
        }

        try {
            Files.createDirectories(chunksDir);
            Path partFile = chunksDir.resolve("." + safeChunkName + "." + UUID.randomUUID() + ".part").normalize();
            if (!partFile.startsWith(chunksDir)) {
                throw DavException.badRequest("Invalid upload chunk part path");
            }
            return Optional.of(new PreparedChunkPart(safeTransferId, safeChunkName, partFile, effectiveMaxBytes));
        } catch (IOException e) {
            throw DavException.internalError("Failed preparing direct chunk staging path", e);
        }
    }

    @Override
    public PutChunkResult commitDirectChunkPart(
            String ownerUserId,
            String transferId,
            String chunkName,
            Path stagedPartFile,
            long sizeBytes,
            String sha256Hex
    ) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        String safeChunkName = validateChunkName(chunkName);

        Path transferDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId);
        ChunkTransfer transfer = findTransfer(normalizedOwner, safeTransferId)
                .orElseThrow(() -> DavException.notFound("Chunk upload transfer not found or expired: " + safeTransferId));

        if (isActivelyAssembling(transferDir)) {
            deleteQuietly(stagedPartFile);
            throw DavException.conflict("Transfer '" + safeTransferId + "' is currently being assembled");
        }

        Path chunksDir = transferDir.resolve(CHUNKS_DIR);
        if (stagedPartFile == null || !stagedPartFile.toAbsolutePath().normalize().startsWith(chunksDir)) {
            deleteQuietly(stagedPartFile);
            throw DavException.badRequest("Invalid staged chunk part file");
        }

        Path targetChunk = resolveChunkFile(chunksDir, safeChunkName);
        boolean existed = Files.isRegularFile(targetChunk);
        long previousSize = existed ? safeFileSize(targetChunk) : 0L;
        long actualSize = sizeBytes >= 0L ? sizeBytes : safeFileSize(stagedPartFile);

        try {
            if (actualSize > maxChunkBytes) {
                throw new DavException(413,
                        "Chunk size (" + actualSize + " bytes) exceeds maximum allowed chunk size ("
                                + maxChunkBytes + " bytes)");
            }
            long existingOtherBytes = sumChunkBytesExcluding(chunksDir, safeChunkName);
            long projectedTotal = existingOtherBytes + actualSize;
            if (projectedTotal > maxTotalBytes) {
                throw new DavException(413,
                        "Total staged upload size (" + projectedTotal + " bytes) exceeds maximum allowed size ("
                                + maxTotalBytes + " bytes)");
            }
            if (transfer.expectedTotalLength() >= 0L && projectedTotal > transfer.expectedTotalLength()) {
                throw new DavException(413,
                        "Total staged upload size (" + projectedTotal + " bytes) exceeds declared total length ("
                                + transfer.expectedTotalLength() + " bytes)");
            }

            String hex = (sha256Hex != null && sha256Hex.length() == 64)
                    ? sha256Hex.toLowerCase(Locale.ROOT)
                    : hashFileSha256(stagedPartFile);
            moveAtomically(stagedPartFile, targetChunk);
            Instant now = Instant.now();
            String etag = "\"sha256-" + hex.substring(0, 16) + "-" + actualSize + "\"";
            refreshTransferTtlIfDue(transferDir, transfer, now);

            LOG.debug("Direct-staged chunk '{}' ({}B, replaced={} prev={}B) for transfer '{}' user='{}'",
                    safeChunkName, actualSize, existed, previousSize, safeTransferId, normalizedOwner);
            return new PutChunkResult(new UploadedChunk(safeChunkName, actualSize, hex, etag, now), !existed);
        } catch (DavException de) {
            deleteQuietly(stagedPartFile);
            throw de;
        } catch (IOException e) {
            deleteQuietly(stagedPartFile);
            throw DavException.internalError("Failed committing direct-staged chunk '" + safeChunkName + "'", e);
        }
    }

    @Override
    public PutChunkResult putChunk(
            String ownerUserId,
            String transferId,
            String chunkName,
            Path sourceTempFile
    ) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        String safeChunkName = validateChunkName(chunkName);

        Path transferDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId);
        ChunkTransfer transfer = findTransfer(normalizedOwner, safeTransferId)
                .orElseThrow(() -> DavException.notFound("Chunk upload transfer not found or expired: " + safeTransferId));

        if (isActivelyAssembling(transferDir)) {
            throw DavException.conflict("Transfer '" + safeTransferId + "' is currently being assembled");
        }

        Path chunksDir = transferDir.resolve(CHUNKS_DIR);
        Path targetChunk = resolveChunkFile(chunksDir, safeChunkName);
        boolean existed = Files.isRegularFile(targetChunk);
        long previousSize = existed ? safeFileSize(targetChunk) : 0L;

        long incomingSize = 0L;
        if (sourceTempFile != null) {
            incomingSize = safeFileSize(sourceTempFile);
        }
        if (incomingSize > maxChunkBytes) {
            throw new DavException(413,
                    "Chunk size (" + incomingSize + " bytes) exceeds maximum allowed chunk size ("
                            + maxChunkBytes + " bytes)");
        }

        long existingOtherBytes = sumChunkBytesExcluding(chunksDir, safeChunkName);
        long projectedTotal = existingOtherBytes + incomingSize;
        if (projectedTotal > maxTotalBytes) {
            throw new DavException(413,
                    "Total staged upload size (" + projectedTotal + " bytes) exceeds maximum allowed size ("
                            + maxTotalBytes + " bytes)");
        }
        if (transfer.expectedTotalLength() >= 0L && projectedTotal > transfer.expectedTotalLength()) {
            throw new DavException(413,
                    "Total staged upload size (" + projectedTotal + " bytes) exceeds declared total length ("
                            + transfer.expectedTotalLength() + " bytes)");
        }

        Path partFile = chunksDir.resolve("." + safeChunkName + "." + UUID.randomUUID() + ".part");
        try {
            Files.createDirectories(chunksDir);
            MessageDigest sha256 = newDigest("SHA-256");
            long copied = 0L;
            try (OutputStream out = Files.newOutputStream(partFile)) {
                if (sourceTempFile != null && Files.exists(sourceTempFile)) {
                    try (InputStream in = Files.newInputStream(sourceTempFile)) {
                        byte[] buf = new byte[STREAM_BUFFER_BYTES];
                        int n;
                        while ((n = in.read(buf)) >= 0) {
                            if (n > 0) {
                                copied += n;
                                if (copied > maxChunkBytes) {
                                    throw new DavException(413,
                                            "Chunk exceeds maximum allowed chunk size (" + maxChunkBytes + " bytes)");
                                }
                                sha256.update(buf, 0, n);
                                out.write(buf, 0, n);
                            }
                        }
                    }
                }
            }
            moveAtomically(partFile, targetChunk);
            Instant now = Instant.now();
            String hex = HexFormat.of().formatHex(sha256.digest());
            String etag = "\"sha256-" + hex.substring(0, 16) + "-" + copied + "\"";

            // Refresh sliding TTL at most once per minute to eliminate redundant disk writes and
            // avoid NTFS rename contention when clients upload multiple chunks in parallel.
            refreshTransferTtlIfDue(transferDir, transfer, now);

            LOG.debug("Staged chunk '{}' ({}B, replaced={} prev={}B) for transfer '{}' user='{}'",
                    safeChunkName, copied, existed, previousSize, safeTransferId, normalizedOwner);
            return new PutChunkResult(new UploadedChunk(safeChunkName, copied, hex, etag, now), !existed);
        } catch (DavException de) {
            deleteQuietly(partFile);
            throw de;
        } catch (IOException e) {
            deleteQuietly(partFile);
            throw DavException.internalError("Failed persisting upload chunk '" + safeChunkName + "'", e);
        }
    }

    @Override
    public List<UploadedChunk> listChunks(String ownerUserId, String transferId) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        findTransfer(normalizedOwner, safeTransferId)
                .orElseThrow(() -> DavException.notFound("Chunk upload transfer not found or expired: " + safeTransferId));
        Path chunksDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId).resolve(CHUNKS_DIR);
        return listChunkEntries(chunksDir);
    }

    @Override
    public Optional<UploadedChunk> findChunk(String ownerUserId, String transferId, String chunkName) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        String safeChunkName = validateChunkName(chunkName);
        if (findTransfer(normalizedOwner, safeTransferId).isEmpty()) {
            return Optional.empty();
        }
        Path chunkFile = resolveChunkFile(
                resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId).resolve(CHUNKS_DIR),
                safeChunkName
        );
        if (!Files.isRegularFile(chunkFile)) {
            return Optional.empty();
        }
        return Optional.of(toUploadedChunk(safeChunkName, chunkFile));
    }

    @Override
    public boolean deleteChunk(String ownerUserId, String transferId, String chunkName) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        String safeChunkName = validateChunkName(chunkName);
        Path transferDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId);
        if (findTransfer(normalizedOwner, safeTransferId).isEmpty()) {
            return false;
        }
        if (isActivelyAssembling(transferDir)) {
            throw DavException.conflict("Transfer '" + safeTransferId + "' is currently being assembled");
        }
        Path chunkFile = resolveChunkFile(transferDir.resolve(CHUNKS_DIR), safeChunkName);
        try {
            return Files.deleteIfExists(chunkFile);
        } catch (IOException e) {
            throw DavException.internalError("Failed deleting staged chunk '" + safeChunkName + "'", e);
        }
    }

    @Override
    public AssembledUpload openForAssembly(
            String ownerUserId,
            String transferId,
            long overrideExpectedLength,
            String overrideExpectedChecksum,
            String overrideContentType
    ) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        Path transferDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId);
        ChunkTransfer transfer = findTransfer(normalizedOwner, safeTransferId)
                .orElseThrow(() -> DavException.notFound("Chunk upload transfer not found or expired: " + safeTransferId));

        long effectiveExpectedLength = resolveExpectedLength(transfer.expectedTotalLength(), overrideExpectedLength);
        String normalizedOverrideChecksum = normalizeChecksumSpec(overrideExpectedChecksum);
        String effectiveChecksum = resolveExpectedChecksum(transfer.expectedChecksum(), normalizedOverrideChecksum);
        String effectiveContentType = blankToNull(overrideContentType) != null
                ? blankToNull(overrideContentType)
                : transfer.contentType();

        Path lockFile = transferDir.resolve(LOCK_FILE);
        acquireAssemblyLockFile(lockFile, safeTransferId);

        boolean handoffComplete = false;
        try {
            Path chunksDir = transferDir.resolve(CHUNKS_DIR);
            List<UploadedChunk> chunks = listChunkEntries(chunksDir);

            if (chunks.isEmpty() && effectiveExpectedLength != 0L) {
                throw DavException.badRequest("Cannot assemble empty chunk transfer '" + safeTransferId
                        + "': no chunks have been uploaded");
            }

            List<Path> sortedPaths = new ArrayList<>(chunks.size());
            long totalBytes = 0L;
            for (UploadedChunk chunk : chunks) {
                totalBytes += chunk.sizeBytes();
                if (totalBytes > maxTotalBytes) {
                    throw new DavException(413,
                            "Assembled upload size (" + totalBytes + " bytes) exceeds maximum allowed size ("
                                    + maxTotalBytes + " bytes)");
                }
                sortedPaths.add(resolveChunkFile(chunksDir, chunk.name()));
            }

            if (effectiveExpectedLength >= 0L && totalBytes != effectiveExpectedLength) {
                throw DavException.badRequest(
                        "Assembled size (" + totalBytes + " bytes) does not match expected total length ("
                                + effectiveExpectedLength + " bytes)");
            }

            if (effectiveChecksum != null) {
                verifyChecksum(sortedPaths, effectiveChecksum);
            }

            InputStream stream = sortedPaths.isEmpty()
                    ? new ByteArrayInputStream(new byte[0])
                    : new LazyChunkSequenceInputStream(sortedPaths);
            AssembledUpload assembled = new AssembledUpload(
                    stream,
                    totalBytes,
                    sortedPaths.size(),
                    effectiveContentType,
                    () -> deleteQuietly(lockFile),
                    () -> deleteDirectoryQuietly(transferDir)
            );
            handoffComplete = true;
            return assembled;
        } finally {
            if (!handoffComplete) {
                deleteQuietly(lockFile);
            }
        }
    }

    @Override
    public boolean deleteTransfer(String ownerUserId, String transferId) {
        String normalizedOwner = requireOwner(ownerUserId);
        String safeTransferId = validateTransferId(transferId);
        Path transferDir = resolveTransferDir(resolveUserDir(normalizedOwner), safeTransferId);
        if (!Files.exists(transferDir)) {
            return false;
        }
        if (isActivelyAssembling(transferDir)) {
            throw DavException.conflict("Transfer '" + safeTransferId + "' is currently being assembled");
        }
        deleteDirectoryQuietly(transferDir);
        return true;
    }

    @Override
    public int purgeExpired() {
        if (!Files.isDirectory(stagingRoot)) {
            return 0;
        }
        int purged = 0;
        try (DirectoryStream<Path> users = Files.newDirectoryStream(stagingRoot)) {
            for (Path userDir : users) {
                if (!Files.isDirectory(userDir)) {
                    continue;
                }
                purged += purgeExpiredForUser(userDir);
                deleteDirectoryIfEmpty(userDir);
            }
        } catch (IOException e) {
            LOG.warn("Failed scanning chunked upload staging directory '{}': {}", stagingRoot, e.getMessage());
        }
        if (purged > 0) {
            LOG.info("Purged {} expired WebDAV chunked upload transfer(s) from '{}'", purged, stagingRoot);
        }
        return purged;
    }

    private int purgeExpiredForUser(Path userDir) {
        if (!Files.isDirectory(userDir)) {
            return 0;
        }
        Instant now = Instant.now();
        int purged = 0;
        try (DirectoryStream<Path> transfers = Files.newDirectoryStream(userDir)) {
            for (Path transferDir : transfers) {
                if (!Files.isDirectory(transferDir)) {
                    continue;
                }
                if (isActivelyAssembling(transferDir)) {
                    continue;
                }
                Optional<ChunkTransfer> meta = readMetadataUnchecked(transferDir);
                boolean expired;
                if (meta.isPresent()) {
                    expired = meta.get().isExpired(now);
                } else {
                    Instant mtime = safeLastModified(transferDir);
                    expired = mtime.plus(transferTtl).isBefore(now);
                }
                if (expired) {
                    deleteDirectoryQuietly(transferDir);
                    purged++;
                }
            }
        } catch (IOException e) {
            LOG.warn("Failed purging expired transfers in '{}': {}", userDir, e.getMessage());
        }
        return purged;
    }

    private int countActiveTransfers(Path userDir, String normalizedOwner) {
        if (!Files.isDirectory(userDir)) {
            return 0;
        }
        int count = 0;
        Instant now = Instant.now();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(userDir)) {
            for (Path entry : ds) {
                if (!Files.isDirectory(entry)) {
                    continue;
                }
                Optional<ChunkTransfer> meta = readMetadata(entry, normalizedOwner);
                if (meta.isPresent() && !meta.get().isExpired(now)) {
                    count++;
                }
            }
        } catch (IOException e) {
            throw DavException.internalError("Failed counting active transfers", e);
        }
        return count;
    }

    private List<UploadedChunk> listChunkEntries(Path chunksDir) {
        if (!Files.isDirectory(chunksDir)) {
            return List.of();
        }
        List<UploadedChunk> out = new ArrayList<>();
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(chunksDir)) {
            for (Path file : ds) {
                Path fileNamePath = file.getFileName();
                if (fileNamePath == null) {
                    continue;
                }
                String name = fileNamePath.toString();
                if (name.startsWith(".") || !Files.isRegularFile(file)) {
                    continue;
                }
                out.add(toUploadedChunk(name, file));
            }
        } catch (IOException e) {
            throw DavException.internalError("Failed listing staged chunks", e);
        }
        out.sort(Comparator.comparing(UploadedChunk::name));
        return List.copyOf(out);
    }

    private static UploadedChunk toUploadedChunk(String name, Path file) {
        long size = safeFileSize(file);
        Instant modified = safeLastModified(file);
        String etag = "\"chunk-" + size + "-" + modified.toEpochMilli() + "\"";
        return new UploadedChunk(name, size, null, etag, modified);
    }

    private long sumChunkBytesExcluding(Path chunksDir, String excludedChunkName) {
        if (!Files.isDirectory(chunksDir)) {
            return 0L;
        }
        long sum = 0L;
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(chunksDir)) {
            for (Path file : ds) {
                Path fileNamePath = file.getFileName();
                if (fileNamePath == null) {
                    continue;
                }
                String name = fileNamePath.toString();
                if (name.startsWith(".") || name.equals(excludedChunkName) || !Files.isRegularFile(file)) {
                    continue;
                }
                sum += safeFileSize(file);
            }
        } catch (IOException e) {
            throw DavException.internalError("Failed computing staged transfer byte count", e);
        }
        return sum;
    }

    private void acquireAssemblyLockFile(Path lockFile, String transferId) {
        if (Files.exists(lockFile) && isStaleLock(lockFile)) {
            deleteQuietly(lockFile);
        }
        try {
            Files.createFile(lockFile);
            Files.writeString(lockFile, Instant.now().toString(), StandardCharsets.UTF_8);
        } catch (FileAlreadyExistsException e) {
            throw DavException.conflict("Transfer '" + transferId + "' is already being assembled");
        } catch (IOException e) {
            throw DavException.internalError("Failed acquiring assembly lock for transfer '" + transferId + "'", e);
        }
    }

    private boolean isActivelyAssembling(Path transferDir) {
        Path lockFile = transferDir.resolve(LOCK_FILE);
        if (!Files.exists(lockFile)) {
            return false;
        }
        if (isStaleLock(lockFile)) {
            deleteQuietly(lockFile);
            return false;
        }
        return true;
    }

    private static boolean isStaleLock(Path lockFile) {
        Instant mtime = safeLastModified(lockFile);
        return mtime.plus(STALE_ASSEMBLY_LOCK_TTL).isBefore(Instant.now());
    }

    private static long resolveExpectedLength(long transferDeclared, long moveDeclared) {
        if (transferDeclared >= 0L && moveDeclared >= 0L && transferDeclared != moveDeclared) {
            throw DavException.badRequest(
                    "Conflicting expected total length headers (MKCOL=" + transferDeclared + ", MOVE=" + moveDeclared + ")");
        }
        return moveDeclared >= 0L ? moveDeclared : transferDeclared;
    }

    private static String resolveExpectedChecksum(String transferChecksum, String moveChecksum) {
        if (transferChecksum != null && moveChecksum != null && !transferChecksum.equalsIgnoreCase(moveChecksum)) {
            throw DavException.badRequest(
                    "Conflicting checksum headers between MKCOL and MOVE");
        }
        return moveChecksum != null ? moveChecksum : transferChecksum;
    }

    static String normalizeChecksumSpec(String raw) {
        String s = blankToNull(raw);
        if (s == null) {
            return null;
        }
        String algorithm;
        String hex;
        int colon = s.indexOf(':');
        if (colon > 0) {
            algorithm = s.substring(0, colon).trim().toUpperCase(Locale.ROOT);
            hex = s.substring(colon + 1).trim().toLowerCase(Locale.ROOT);
        } else {
            algorithm = "SHA256";
            hex = s.toLowerCase(Locale.ROOT);
        }
        String canonicalAlg = switch (algorithm) {
            case "SHA256", "SHA-256" -> "SHA256";
            case "SHA1", "SHA-1" -> "SHA1";
            case "MD5" -> "MD5";
            default -> throw DavException.badRequest(
                    "Unsupported checksum algorithm '" + algorithm + "' (supported: SHA256, SHA1, MD5)");
        };
        int expectedHexLen = switch (canonicalAlg) {
            case "SHA256" -> 64;
            case "SHA1" -> 40;
            case "MD5" -> 32;
            default -> 64;
        };
        if (hex.length() != expectedHexLen || !isLowerHex(hex)) {
            throw DavException.badRequest("Invalid " + canonicalAlg + " checksum format");
        }
        return canonicalAlg + ":" + hex;
    }

    private static boolean isLowerHex(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static void verifyChecksum(List<Path> sortedPaths, String normalizedSpec) {
        int colon = normalizedSpec.indexOf(':');
        String alg = normalizedSpec.substring(0, colon);
        String expectedHex = normalizedSpec.substring(colon + 1);
        String jcaAlg = switch (alg) {
            case "SHA256" -> "SHA-256";
            case "SHA1" -> "SHA-1";
            case "MD5" -> "MD5";
            default -> throw DavException.badRequest("Unsupported checksum algorithm: " + alg);
        };
        MessageDigest digest = newDigest(jcaAlg);
        byte[] buf = new byte[STREAM_BUFFER_BYTES];
        for (Path p : sortedPaths) {
            try (InputStream in = Files.newInputStream(p)) {
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (n > 0) {
                        digest.update(buf, 0, n);
                    }
                }
            } catch (IOException e) {
                throw DavException.internalError("Failed verifying assembled upload checksum", e);
            }
        }
        String actualHex = HexFormat.of().formatHex(digest.digest());
        if (!actualHex.equalsIgnoreCase(expectedHex)) {
            throw DavException.badRequest(
                    "Assembled checksum mismatch (" + alg + " expected=" + expectedHex + ", actual=" + actualHex + ")");
        }
    }

    private void writeMetadata(Path transferDir, ChunkTransfer transfer) throws IOException {
        ObjectNode node = CoreJson.objectNode();
        node.put("transferId", transfer.transferId());
        node.put("ownerUserId", transfer.ownerUserId());
        node.put("expectedTotalLength", transfer.expectedTotalLength());
        if (transfer.expectedChecksum() != null) {
            node.put("expectedChecksum", transfer.expectedChecksum());
        }
        if (transfer.contentType() != null) {
            node.put("contentType", transfer.contentType());
        }
        node.put("createdAt", transfer.createdAt().toString());
        node.put("lastModifiedAt", transfer.lastModifiedAt().toString());
        node.put("expiresAt", transfer.expiresAt().toString());

        Path tmp = transferDir.resolve("._meta." + UUID.randomUUID() + ".tmp");
        Path meta = transferDir.resolve(META_FILE);
        try {
            Files.writeString(tmp, CoreJson.encode(node), StandardCharsets.UTF_8);
            moveAtomically(tmp, meta);
        } finally {
            deleteQuietly(tmp);
        }
    }

    private Optional<ChunkTransfer> readMetadata(Path transferDir, String expectedOwner) {
        Optional<ChunkTransfer> meta = readMetadataUnchecked(transferDir);
        if (meta.isEmpty()) {
            return Optional.empty();
        }
        if (!meta.get().ownerUserId().equalsIgnoreCase(expectedOwner)) {
            return Optional.empty();
        }
        return meta;
    }

    private Optional<ChunkTransfer> readMetadataUnchecked(Path transferDir) {
        Path metaFile = transferDir.resolve(META_FILE);
        if (!Files.isRegularFile(metaFile)) {
            return Optional.empty();
        }
        try {
            ObjectNode obj = CoreJson.parseObject(Files.readString(metaFile, StandardCharsets.UTF_8));
            String transferId = CoreJson.getString(obj, "transferId", null);
            String ownerUserId = CoreJson.getString(obj, "ownerUserId", null);
            if (transferId == null || ownerUserId == null) {
                return Optional.empty();
            }
            long expectedTotalLength = CoreJson.getLong(obj, "expectedTotalLength", -1L);
            String expectedChecksum = blankToNull(CoreJson.getString(obj, "expectedChecksum", null));
            String contentType = blankToNull(CoreJson.getString(obj, "contentType", null));
            Instant createdAt = parseInstant(CoreJson.getString(obj, "createdAt", null), Instant.now());
            Instant lastModifiedAt = parseInstant(CoreJson.getString(obj, "lastModifiedAt", null), createdAt);
            Instant expiresAt = parseInstant(CoreJson.getString(obj, "expiresAt", null), lastModifiedAt.plus(transferTtl));
            return Optional.of(new ChunkTransfer(
                    transferId, ownerUserId, expectedTotalLength, expectedChecksum,
                    contentType, createdAt, lastModifiedAt, expiresAt
            ));
        } catch (Exception e) {
            LOG.warn("Ignoring unreadable chunk transfer metadata at '{}': {}", metaFile, e.getMessage());
            return Optional.empty();
        }
    }

    private Path resolveUserDir(String normalizedOwner) {
        String hash = sha256Hex(normalizedOwner.toLowerCase(Locale.ROOT)).substring(0, 32);
        Path dir = stagingRoot.resolve("u_" + hash).normalize();
        if (!dir.startsWith(stagingRoot)) {
            throw DavException.badRequest("Invalid upload staging user path");
        }
        return dir;
    }

    private Path resolveTransferDir(Path userDir, String safeTransferId) {
        Path dir = userDir.resolve(safeTransferId).normalize();
        if (!dir.startsWith(userDir)) {
            throw DavException.badRequest("Invalid upload transfer path");
        }
        return dir;
    }

    private Path resolveChunkFile(Path chunksDir, String safeChunkName) {
        Path file = chunksDir.resolve(safeChunkName).normalize();
        if (!file.startsWith(chunksDir)) {
            throw DavException.badRequest("Invalid upload chunk path");
        }
        return file;
    }

    private static String requireOwner(String ownerUserId) {
        if (ownerUserId == null || ownerUserId.isBlank()) {
            throw DavException.unauthorized("Authenticated user is required for chunked upload");
        }
        return ownerUserId.trim();
    }

    public static String validateTransferId(String transferId) {
        if (transferId == null || !SAFE_TRANSFER_ID.matcher(transferId).matches()) {
            throw DavException.badRequest(
                    "Invalid transfer ID '" + transferId + "' (allowed: 1-128 ASCII letters, digits, '_', '-')");
        }
        return transferId;
    }

    public static String validateChunkName(String chunkName) {
        if (chunkName == null
                || ".file".equals(chunkName)
                || META_FILE.equals(chunkName)
                || LOCK_FILE.equals(chunkName)
                || !SAFE_CHUNK_NAME.matcher(chunkName).matches()) {
            throw DavException.badRequest(
                    "Invalid chunk name '" + chunkName + "' (allowed: 1-64 ASCII letters, digits, '.', '_', '-'; cannot start with '.')");
        }
        return chunkName;
    }

    private static void moveAtomically(Path source, Path target) throws IOException {
        try {
            Files.move(source, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(source, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private void refreshTransferTtlIfDue(Path transferDir, ChunkTransfer transfer, Instant now) {
        if (transfer.lastModifiedAt() != null
                && !transfer.lastModifiedAt().plus(META_REFRESH_MIN_INTERVAL).isBefore(now)) {
            return;
        }
        ChunkTransfer refreshed = new ChunkTransfer(
                transfer.transferId(),
                transfer.ownerUserId(),
                transfer.expectedTotalLength(),
                transfer.expectedChecksum(),
                transfer.contentType(),
                transfer.createdAt(),
                now,
                now.plus(transferTtl)
        );
        try {
            writeMetadata(transferDir, refreshed);
        } catch (IOException refreshErr) {
            LOG.debug("Skipped concurrent sliding-TTL metadata refresh for '{}': {}",
                    transfer.transferId(), refreshErr.getMessage());
        }
    }

    private static String hashFileSha256(Path file) throws IOException {
        MessageDigest sha256 = newDigest("SHA-256");
        if (file != null && Files.isRegularFile(file)) {
            try (InputStream in = Files.newInputStream(file)) {
                byte[] buf = new byte[STREAM_BUFFER_BYTES];
                int n;
                while ((n = in.read(buf)) >= 0) {
                    if (n > 0) {
                        sha256.update(buf, 0, n);
                    }
                }
            }
        }
        return HexFormat.of().formatHex(sha256.digest());
    }

    private static MessageDigest newDigest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("Missing JCA digest algorithm: " + algorithm, e);
        }
    }

    private static String sha256Hex(String input) {
        MessageDigest md = newDigest("SHA-256");
        return HexFormat.of().formatHex(md.digest(input.getBytes(StandardCharsets.UTF_8)));
    }

    private static Instant parseInstant(String raw, Instant fallback) {
        if (raw == null || raw.isBlank()) {
            return fallback;
        }
        try {
            return Instant.parse(raw.trim());
        } catch (Exception e) {
            return fallback;
        }
    }

    private static String blankToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static long safeFileSize(Path path) {
        try {
            return Files.size(path);
        } catch (IOException e) {
            return 0L;
        }
    }

    private static Instant safeLastModified(Path path) {
        try {
            FileTime ft = Files.getLastModifiedTime(path);
            return ft != null ? ft.toInstant() : Instant.EPOCH;
        } catch (IOException e) {
            return Instant.EPOCH;
        }
    }

    private static void deleteQuietly(Path path) {
        if (path != null) {
            try {
                Files.deleteIfExists(path);
            } catch (IOException ignored) {
            }
        }
    }

    private static void deleteDirectoryIfEmpty(Path dir) {
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(dir)) {
            if (!ds.iterator().hasNext()) {
                Files.deleteIfExists(dir);
            }
        } catch (IOException ignored) {
        }
    }

    private static void deleteDirectoryQuietly(Path dir) {
        if (dir == null || !Files.exists(dir)) {
            return;
        }
        try (var walk = Files.walk(dir)) {
            List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        } catch (IOException e) {
            LOG.warn("Failed cleaning up chunk staging directory '{}': {}", dir, e.getMessage());
        }
    }

    /**
     * Opens one chunk file at a time in lexicographical order so assembling a transfer with hundreds
     * or thousands of chunks consumes only a single OS file descriptor and constant heap.
     */
    private static final class LazyChunkSequenceInputStream extends InputStream {
        private final List<Path> files;
        private int index;
        private InputStream current;
        private boolean closed;

        LazyChunkSequenceInputStream(List<Path> files) {
            this.files = List.copyOf(files);
        }

        @Override
        public int read() throws IOException {
            byte[] single = new byte[1];
            int n = read(single, 0, 1);
            return n == -1 ? -1 : (single[0] & 0xFF);
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (closed) {
                throw new IOException("Stream already closed");
            }
            if (len == 0) {
                return 0;
            }
            while (true) {
                if (current == null) {
                    if (index >= files.size()) {
                        return -1;
                    }
                    current = Files.newInputStream(files.get(index++));
                }
                int n = current.read(b, off, len);
                if (n >= 0) {
                    return n;
                }
                closeCurrent();
            }
        }

        @Override
        public void close() throws IOException {
            closed = true;
            closeCurrent();
        }

        private void closeCurrent() throws IOException {
            if (current != null) {
                InputStream toClose = current;
                current = null;
                toClose.close();
            }
        }
    }
}
