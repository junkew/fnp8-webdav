package nl.ecm.gateway.core.upload;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

/**
 * Hexagonal storage port for Nextcloud/ownCloud-style WebDAV chunked uploads staged under
 * {@code /dav/uploads/{user}/{transfer-id}}.
 */
public interface ChunkedUploadStore {

    record PutChunkResult(UploadedChunk chunk, boolean created) {
    }

    /**
     * Same-mount staging target allocated for zero-copy streaming directly into the transfer's
     * {@code chunks/} directory (eliminates temp-file double writes and cross-mount copies on PVCs).
     */
    record PreparedChunkPart(String transferId, String chunkName, Path partFile, long maxAllowedBytes) {
    }

    default Optional<PreparedChunkPart> prepareDirectChunkPart(
            String ownerUserId,
            String transferId,
            String chunkName,
            long declaredContentLength
    ) {
        return Optional.empty();
    }

    default PutChunkResult commitDirectChunkPart(
            String ownerUserId,
            String transferId,
            String chunkName,
            Path stagedPartFile,
            long sizeBytes,
            String sha256Hex
    ) {
        return putChunk(ownerUserId, transferId, chunkName, stagedPartFile);
    }

    ChunkTransfer createTransfer(
            String ownerUserId,
            String transferId,
            long expectedTotalLength,
            String expectedChecksum,
            String contentType
    );

    Optional<ChunkTransfer> findTransfer(String ownerUserId, String transferId);

    List<ChunkTransfer> listTransfers(String ownerUserId);

    PutChunkResult putChunk(
            String ownerUserId,
            String transferId,
            String chunkName,
            Path sourceTempFile
    );

    List<UploadedChunk> listChunks(String ownerUserId, String transferId);

    Optional<UploadedChunk> findChunk(String ownerUserId, String transferId, String chunkName);

    boolean deleteChunk(String ownerUserId, String transferId, String chunkName);

    AssembledUpload openForAssembly(
            String ownerUserId,
            String transferId,
            long overrideExpectedLength,
            String overrideExpectedChecksum,
            String overrideContentType
    );

    boolean deleteTransfer(String ownerUserId, String transferId);

    int purgeExpired();
}
