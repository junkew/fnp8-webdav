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
