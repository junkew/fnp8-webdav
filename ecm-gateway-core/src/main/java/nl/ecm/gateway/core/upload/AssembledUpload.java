package nl.ecm.gateway.core.upload;

import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Streaming view over a locked, verified, lexicographically ordered chunk transfer ready to be
 * written into the target ECM repository.
 *
 * <p>Call {@link #markCommitted()} only after the target repository commit has succeeded. When
 * {@link #close()} runs, it closes all open chunk file handles first, then either deletes the entire
 * staging directory (if committed) or releases only the assembly lock (if failed/aborted) so chunks
 * remain intact for retry.
 */
public final class AssembledUpload implements AutoCloseable {

    private final InputStream contentStream;
    private final long totalBytes;
    private final int chunkCount;
    private final String contentType;
    private final Runnable releaseLock;
    private final Runnable cleanupTransfer;
    private final AtomicBoolean committed = new AtomicBoolean(false);
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public AssembledUpload(
            InputStream contentStream,
            long totalBytes,
            int chunkCount,
            String contentType,
            Runnable releaseLock,
            Runnable cleanupTransfer
    ) {
        this.contentStream = Objects.requireNonNull(contentStream, "contentStream");
        this.totalBytes = totalBytes;
        this.chunkCount = chunkCount;
        this.contentType = contentType;
        this.releaseLock = releaseLock;
        this.cleanupTransfer = cleanupTransfer;
    }

    public InputStream contentStream() {
        return contentStream;
    }

    public long totalBytes() {
        return totalBytes;
    }

    public int chunkCount() {
        return chunkCount;
    }

    public String contentType() {
        return contentType;
    }

    public void markCommitted() {
        committed.set(true);
    }

    @Override
    public void close() throws IOException {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        try {
            contentStream.close();
        } finally {
            if (committed.get() && cleanupTransfer != null) {
                cleanupTransfer.run();
            } else if (releaseLock != null) {
                releaseLock.run();
            }
        }
    }
}
