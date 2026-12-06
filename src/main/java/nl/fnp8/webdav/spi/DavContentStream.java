package nl.fnp8.webdav.spi;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;

/**
 * Streaming content handle returned by {@link DavRepository#openContent(DavPath)}.
 */
public final class DavContentStream implements AutoCloseable {

    private final InputStream stream;
    private final String contentType;
    private final long contentLength;
    private final String etag;
    private final Instant lastModifiedAt;
    private final Runnable onClose;

    public DavContentStream(
            InputStream stream,
            String contentType,
            long contentLength,
            String etag,
            Instant lastModifiedAt
    ) {
        this(stream, contentType, contentLength, etag, lastModifiedAt, null);
    }

    public DavContentStream(
            InputStream stream,
            String contentType,
            long contentLength,
            String etag,
            Instant lastModifiedAt,
            Runnable onClose
    ) {
        this.stream = stream;
        this.contentType = (contentType == null || contentType.isBlank()) ? "application/octet-stream" : contentType;
        this.contentLength = contentLength;
        this.etag = etag;
        this.lastModifiedAt = lastModifiedAt;
        this.onClose = onClose;
    }

    public InputStream stream() {
        return stream;
    }

    public String contentType() {
        return contentType;
    }

    public long contentLength() {
        return contentLength;
    }

    public String etag() {
        return etag;
    }

    public Instant lastModifiedAt() {
        return lastModifiedAt;
    }

    @Override
    public void close() throws IOException {
        try {
            if (stream != null) {
                stream.close();
            }
        } finally {
            if (onClose != null) {
                onClose.run();
            }
        }
    }
}
