package nl.ecm.gateway.protocol.http;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Consumer;

import io.vertx.core.Vertx;
import io.vertx.core.file.AsyncFile;
import io.vertx.core.file.OpenOptions;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

/**
 * Shared non-blocking Vert.x upload streamer that pipes large HTTP request bodies (WebDAV {@code PUT}
 * and WOPI {@code PutFile}) directly to a temporary file on disk before handing off to a Virtual Thread.
 */
@ApplicationScoped
public class TempFileUploadStreamer {

    @Inject
    Vertx vertx;

    public void streamToTempFile(
            RoutingContext ctx,
            String tempPrefix,
            Consumer<Path> onReady,
            Consumer<Throwable> onError
    ) {
        ctx.request().pause();
        Path tempFile;
        try {
            tempFile = Files.createTempFile(tempPrefix, ".tmp");
        } catch (IOException e) {
            ctx.request().resume();
            onError.accept(e);
            return;
        }

        OpenOptions opts = new OpenOptions().setWrite(true).setCreate(true).setTruncateExisting(true);
        vertx.fileSystem().open(tempFile.toString(), opts)
                .onSuccess(asyncFile -> pipe(ctx, tempFile, asyncFile, onReady, onError))
                .onFailure(err -> {
                    deleteQuietly(tempFile);
                    ctx.request().resume();
                    onError.accept(err);
                });
    }

    private static void pipe(
            RoutingContext ctx,
            Path tempFile,
            AsyncFile asyncFile,
            Consumer<Path> onReady,
            Consumer<Throwable> onError
    ) {
        ctx.request().pipeTo(asyncFile)
                .onSuccess(v -> onReady.accept(tempFile))
                .onFailure(err -> {
                    deleteQuietly(tempFile);
                    onError.accept(err);
                });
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
