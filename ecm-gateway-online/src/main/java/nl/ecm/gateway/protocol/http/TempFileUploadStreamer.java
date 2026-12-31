package nl.ecm.gateway.protocol.http;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import io.vertx.core.Vertx;
import io.vertx.core.file.AsyncFile;
import io.vertx.core.file.OpenOptions;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavException;

/**
 * Non-blocking Vert.x upload streamer that pipes HTTP request bodies (WebDAV {@code PUT}, REST
 * upload, and WOPI {@code PutFile}) directly to a temporary file on disk using Vert.x
 * {@link AsyncFile} with explicit streaming byte limits (protecting against chunked disk-fill DoS)
 * and clean file-handle closure before deletion.
 */
@ApplicationScoped
public class TempFileUploadStreamer {

    private static final long MAX_UPLOAD_BYTES = 500L * 1024L * 1024L;

    public record StreamedFile(Path path, long bytesWritten, String sha256Hex) {
    }

    @Inject
    Vertx vertx;

    public void streamToPathWithSha256(
            RoutingContext ctx,
            Path targetFile,
            long maxUploadBytes,
            Consumer<StreamedFile> onReady,
            Consumer<Throwable> onError
    ) {
        long effectiveLimit = maxUploadBytes >= 0L ? maxUploadBytes : MAX_UPLOAD_BYTES;
        if (!ctx.request().isEnded()) {
            ctx.request().pause();
        }
        long declaredLength = parseContentLength(ctx.request().getHeader("Content-Length"));
        if (declaredLength > effectiveLimit) {
            onError.accept(new DavException(413, "Upload exceeds maximum size of " + effectiveLimit + " bytes"));
            return;
        }

        String targetPathStr = targetFile.toAbsolutePath().normalize().toString();
        OpenOptions opts = new OpenOptions().setWrite(true).setCreate(true).setTruncateExisting(true);
        vertx.fileSystem().open(targetPathStr, opts)
                .onSuccess(asyncFile -> pipeWithLimitAndDigest(ctx, targetFile, asyncFile, effectiveLimit, onReady, onError))
                .onFailure(err -> {
                    vertx.fileSystem().delete(targetPathStr);
                    ctx.request().resume();
                    onError.accept(err);
                });
    }

    public void streamToTempFile(
            RoutingContext ctx,
            String tempPrefix,
            Consumer<Path> onReady,
            Consumer<Throwable> onError
    ) {
        streamToTempFile(ctx, tempPrefix, MAX_UPLOAD_BYTES, onReady, onError);
    }

    public void streamToTempFile(
            RoutingContext ctx,
            String tempPrefix,
            long maxUploadBytes,
            Consumer<Path> onReady,
            Consumer<Throwable> onError
    ) {
        long effectiveLimit = maxUploadBytes > 0L ? maxUploadBytes : MAX_UPLOAD_BYTES;
        if (!ctx.request().isEnded()) {
            ctx.request().pause();
        }
        long declaredLength = parseContentLength(ctx.request().getHeader("Content-Length"));
        if (declaredLength > effectiveLimit) {
            onError.accept(new DavException(413, "Upload exceeds maximum size of " + effectiveLimit + " bytes"));
            return;
        }

        vertx.fileSystem().createTempFile(tempPrefix, ".tmp")
                .onFailure(err -> {
                    ctx.request().resume();
                    onError.accept(err);
                })
                .onSuccess(tempPathStr -> {
                    Path tempFile = Path.of(tempPathStr);
                    OpenOptions opts = new OpenOptions().setWrite(true).setCreate(true).setTruncateExisting(true);
                    vertx.fileSystem().open(tempPathStr, opts)
                            .onSuccess(asyncFile -> pipeWithLimit(ctx, tempFile, asyncFile, effectiveLimit, onReady, onError))
                            .onFailure(err -> {
                                vertx.fileSystem().delete(tempPathStr);
                                ctx.request().resume();
                                onError.accept(err);
                            });
                });
    }

    private void pipeWithLimit(
            RoutingContext ctx,
            Path tempFile,
            AsyncFile asyncFile,
            long maxUploadBytes,
            Consumer<Path> onReady,
            Consumer<Throwable> onError
    ) {
        if (ctx.request().isEnded()) {
            asyncFile.close()
                    .onSuccess(v -> onReady.accept(tempFile))
                    .onFailure(err -> {
                        vertx.fileSystem().delete(tempFile.toString());
                        onError.accept(err);
                    });
            return;
        }
        AtomicLong totalBytes = new AtomicLong(0L);
        AtomicBoolean finished = new AtomicBoolean(false);

        // Increase AsyncFile write queue from Vert.x default 128 KB to 512 KB for smooth multi-MB streaming,
        // and register drain/exception handlers ONCE before attaching the request chunk handler.
        asyncFile.setWriteQueueMaxSize(512 * 1024);
        asyncFile.exceptionHandler(err -> {
            if (finished.compareAndSet(false, true)) {
                ctx.request().pause();
                asyncFile.close().onComplete(v -> vertx.fileSystem().delete(tempFile.toString()));
                onError.accept(err);
            }
        });
        asyncFile.drainHandler(v -> {
            if (!finished.get()) {
                ctx.request().resume();
            }
        });

        ctx.request()
                .exceptionHandler(err -> {
                    if (finished.compareAndSet(false, true)) {
                        asyncFile.close().onComplete(v -> vertx.fileSystem().delete(tempFile.toString()));
                        onError.accept(err);
                    }
                })
                .handler(chunk -> {
                    if (finished.get()) {
                        return;
                    }
                    if (totalBytes.addAndGet(chunk.length()) > maxUploadBytes) {
                        if (finished.compareAndSet(false, true)) {
                            ctx.request().pause();
                            asyncFile.close().onComplete(v -> vertx.fileSystem().delete(tempFile.toString()));
                            onError.accept(new DavException(413, "Upload exceeds maximum size of " + maxUploadBytes + " bytes"));
                        }
                        return;
                    }
                    asyncFile.write(chunk);
                    if (asyncFile.writeQueueFull()) {
                        ctx.request().pause();
                        // Guard against drain completing before pause() took effect
                        if (!asyncFile.writeQueueFull() && !finished.get()) {
                            ctx.request().resume();
                        }
                    }
                })
                .endHandler(v -> {
                    if (finished.compareAndSet(false, true)) {
                        asyncFile.flush().compose(f -> asyncFile.close())
                                .onSuccess(closed -> onReady.accept(tempFile))
                                .onFailure(err -> {
                                    vertx.fileSystem().delete(tempFile.toString());
                                    onError.accept(err);
                                });
                    }
                })
                .resume();
    }

    private void pipeWithLimitAndDigest(
            RoutingContext ctx,
            Path targetFile,
            AsyncFile asyncFile,
            long maxUploadBytes,
            Consumer<StreamedFile> onReady,
            Consumer<Throwable> onError
    ) {
        MessageDigest sha256 = newSha256();
        if (ctx.request().isEnded()) {
            asyncFile.close()
                    .onSuccess(v -> onReady.accept(
                            new StreamedFile(targetFile, 0L, HexFormat.of().formatHex(sha256.digest()))))
                    .onFailure(err -> {
                        vertx.fileSystem().delete(targetFile.toString());
                        onError.accept(err);
                    });
            return;
        }
        AtomicLong totalBytes = new AtomicLong(0L);
        AtomicBoolean finished = new AtomicBoolean(false);

        asyncFile.setWriteQueueMaxSize(512 * 1024);
        asyncFile.exceptionHandler(err -> {
            if (finished.compareAndSet(false, true)) {
                ctx.request().pause();
                asyncFile.close().onComplete(v -> vertx.fileSystem().delete(targetFile.toString()));
                onError.accept(err);
            }
        });
        asyncFile.drainHandler(v -> {
            if (!finished.get()) {
                ctx.request().resume();
            }
        });

        ctx.request()
                .exceptionHandler(err -> {
                    if (finished.compareAndSet(false, true)) {
                        asyncFile.close().onComplete(v -> vertx.fileSystem().delete(targetFile.toString()));
                        onError.accept(err);
                    }
                })
                .handler(chunk -> {
                    if (finished.get()) {
                        return;
                    }
                    int len = chunk.length();
                    if (totalBytes.addAndGet(len) > maxUploadBytes) {
                        if (finished.compareAndSet(false, true)) {
                            ctx.request().pause();
                            asyncFile.close().onComplete(v -> vertx.fileSystem().delete(targetFile.toString()));
                            onError.accept(new DavException(413, "Upload exceeds maximum size of " + maxUploadBytes + " bytes"));
                        }
                        return;
                    }
                    if (len > 0) {
                        sha256.update(chunk.getBytes());
                    }
                    asyncFile.write(chunk);
                    if (asyncFile.writeQueueFull()) {
                        ctx.request().pause();
                        if (!asyncFile.writeQueueFull() && !finished.get()) {
                            ctx.request().resume();
                        }
                    }
                })
                .endHandler(v -> {
                    if (finished.compareAndSet(false, true)) {
                        String hex = HexFormat.of().formatHex(sha256.digest());
                        long written = totalBytes.get();
                        asyncFile.flush().compose(f -> asyncFile.close())
                                .onSuccess(closed -> onReady.accept(new StreamedFile(targetFile, written, hex)))
                                .onFailure(err -> {
                                    vertx.fileSystem().delete(targetFile.toString());
                                    onError.accept(err);
                                });
                    }
                })
                .resume();
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static long parseContentLength(String raw) {
        if (raw == null || raw.isBlank()) {
            return -1L;
        }
        try {
            return Long.parseLong(raw.trim());
        } catch (NumberFormatException e) {
            return -1L;
        }
    }

    public static void deleteQuietly(Path path) {
        if (path != null) {
            try {
                Files.deleteIfExists(path);
            } catch (IOException ignore) {
            }
        }
    }
}
