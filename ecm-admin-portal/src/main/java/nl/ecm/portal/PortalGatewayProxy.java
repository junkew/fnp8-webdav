package nl.ecm.portal;

import java.io.BufferedOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Lightweight Backend-for-Frontend (BFF) proxy in {@code ecm-admin-portal} that forwards
 * {@code /api/v1/*} calls from the React SPA to {@code ecm-gateway-online} over verified HTTPS
 * with chunked streaming + backpressure (never buffering large uploads/downloads in heap),
 * while propagating {@code Authorization} Bearer tokens and {@code Cookie} headers without ever
 * touching passwords.
 */
@ApplicationScoped
public class PortalGatewayProxy {

    private static final Logger LOG = LoggerFactory.getLogger(PortalGatewayProxy.class);
    private static final int STREAM_CHUNK_SIZE = 64 * 1024;
    private static final int IN_MEMORY_REQ_THRESHOLD = 1024 * 1024;
    private static final Set<String> FORWARDED_REQ_HEADERS = Set.of(
            "authorization", "content-type", "accept", "cookie", "x-wopi-dev-user"
    );
    private static final Set<String> FORWARDED_RES_HEADERS = Set.of(
            "content-type", "content-disposition", "content-security-policy",
            "set-cookie", "cache-control", "content-length", "retry-after"
    );

    @ConfigProperty(name = "portal.gateway-url", defaultValue = "https://localhost:8443")
    String gatewayUrl;

    @ConfigProperty(name = "portal.trust-store-file")
    Optional<String> trustStoreFile;

    @ConfigProperty(name = "portal.trust-store-password", defaultValue = "ecm-dev-tls-changeit")
    String trustStorePassword;

    private volatile HttpClient httpClient;

    void registerRoutes(@Observes Router router) {
        router.route("/*").order(-1000).handler(ctx -> {
            ctx.response()
                    .putHeader("X-Content-Type-Options", "nosniff")
                    .putHeader("X-Frame-Options", "DENY")
                    .putHeader("Referrer-Policy", "no-referrer")
                    .putHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
                    .putHeader("Content-Security-Policy",
                            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                                    + "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'");
            if (ctx.request().isSSL()) {
                ctx.response().putHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
            }
            ctx.next();
        });

        router.get("/portal/health").order(10).handler(ctx -> {
            JsonObject health = new JsonObject()
                    .put("status", "UP")
                    .put("service", "ecm-admin-portal")
                    .put("gatewayUrl", normalizedGatewayUrl());
            ctx.response()
                    .setStatusCode(200)
                    .putHeader("Content-Type", "application/json; charset=utf-8")
                    .end(health.encode());
        });

        router.get("/portal/oidc/login").order(10).handler(ctx -> ctx.response()
                .setStatusCode(302)
                .putHeader("Location", normalizedGatewayUrl() + "/wopi/oidc/login?returnTo=portal")
                .end());

        router.get("/portal/oidc/logout").order(10).handler(ctx -> ctx.response()
                .setStatusCode(302)
                .putHeader("Location", normalizedGatewayUrl() + "/wopi/oidc/logout")
                .end());

        router.route("/api/v1/*").order(20).handler(this::proxyToGateway);

        LOG.info("ECM Admin Portal BFF initialized (forwarding /api/v1/* -> {})", normalizedGatewayUrl());
    }

    public String normalizedGatewayUrl() {
        String base = gatewayUrl == null ? "https://localhost:8443" : gatewayUrl.trim();
        return base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
    }

    private void proxyToGateway(RoutingContext ctx) {
        if (ctx.request().isEnded()) {
            Thread.ofVirtual().start(() -> forward(ctx, new byte[0], null));
            return;
        }
        Buffer acc = Buffer.buffer();
        final Path[] spillFile = {null};
        final OutputStream[] spillOut = {null};

        ctx.request()
                .exceptionHandler(err -> {
                    closeQuietly(spillOut[0], spillFile[0]);
                    sendGatewayError(ctx, 400, "Failed to read request body: " + err.getMessage());
                })
                .handler(chunk -> {
                    try {
                        if (spillOut[0] == null) {
                            if (acc.length() + chunk.length() <= IN_MEMORY_REQ_THRESHOLD) {
                                acc.appendBuffer(chunk);
                                return;
                            }
                            Path tmp = Files.createTempFile("ecm-portal-proxy-", ".tmp");
                            OutputStream os = new BufferedOutputStream(Files.newOutputStream(tmp), STREAM_CHUNK_SIZE);
                            os.write(acc.getBytes());
                            spillFile[0] = tmp;
                            spillOut[0] = os;
                        }
                        spillOut[0].write(chunk.getBytes());
                    } catch (Exception e) {
                        closeQuietly(spillOut[0], spillFile[0]);
                        sendGatewayError(ctx, 500, "Failed buffering upload stream: " + e.getMessage());
                    }
                })
                .endHandler(v -> {
                    try {
                        if (spillOut[0] != null) {
                            spillOut[0].close();
                            spillOut[0] = null;
                        }
                    } catch (Exception e) {
                        closeQuietly(null, spillFile[0]);
                        sendGatewayError(ctx, 500, "Failed finalizing upload stream: " + e.getMessage());
                        return;
                    }
                    Path tmp = spillFile[0];
                    byte[] bodyBytes = tmp == null ? acc.getBytes() : null;
                    Thread.ofVirtual().start(() -> forward(ctx, bodyBytes, tmp));
                })
                .resume();
    }

    private void forward(RoutingContext ctx, byte[] bodyBytes, Path spillFile) {
        try {
            String rawUri = ctx.request().uri();
            URI target = URI.create(normalizedGatewayUrl() + rawUri);

            HttpRequest.BodyPublisher publisher;
            if (spillFile != null) {
                publisher = HttpRequest.BodyPublishers.ofFile(spillFile);
            } else if (bodyBytes == null || bodyBytes.length == 0) {
                publisher = HttpRequest.BodyPublishers.noBody();
            } else {
                publisher = HttpRequest.BodyPublishers.ofByteArray(bodyBytes);
            }

            HttpRequest.Builder reqBuilder = HttpRequest.newBuilder(target)
                    .timeout(Duration.ofSeconds(120))
                    .method(ctx.request().method().name(), publisher);

            for (var entry : ctx.request().headers()) {
                String lower = entry.getKey().toLowerCase();
                if (FORWARDED_REQ_HEADERS.contains(lower)) {
                    reqBuilder.header(entry.getKey(), entry.getValue());
                }
            }

            HttpResponse<InputStream> upstream = client().send(reqBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());
            var resp = ctx.response().setStatusCode(upstream.statusCode());
            String contentType = upstream.headers().firstValue("content-type").orElse("");
            String clientAcceptEnc = ctx.request().getHeader("Accept-Encoding");
            boolean allowGzip = clientAcceptEnc != null && clientAcceptEnc.toLowerCase().contains("gzip")
                    && (contentType.contains("application/json") || contentType.contains("text/"));
            boolean hasContentLength = false;
            for (var entry : upstream.headers().map().entrySet()) {
                String lower = entry.getKey().toLowerCase();
                if (FORWARDED_RES_HEADERS.contains(lower)) {
                    if ("content-length".equals(lower)) {
                        if (allowGzip) {
                            continue;
                        }
                        hasContentLength = true;
                    }
                    List<String> values = entry.getValue();
                    for (String v : values) {
                        resp.headers().add(entry.getKey(), v);
                    }
                }
            }
            if (allowGzip) {
                resp.headers().remove("Content-Encoding");
            }
            if (!hasContentLength) {
                resp.setChunked(true);
            }

            try (InputStream in = upstream.body()) {
                streamWithBackpressure(in, resp);
            }
            if (!resp.ended()) {
                resp.end();
            }
        } catch (Exception e) {
            String detail = e.getMessage() != null && !e.getMessage().isBlank()
                    ? e.getClass().getSimpleName() + ": " + e.getMessage()
                    : e.getClass().getSimpleName();
            LOG.warn("Portal proxy could not reach gateway at {}: {}", normalizedGatewayUrl(), detail);
            sendGatewayError(ctx, 502,
                    "Kan ECM Gateway niet bereiken op " + normalizedGatewayUrl()
                            + ". Start ecm-gateway-online eerst over HTTPS (poort 8443). (" + detail + ")");
        } finally {
            closeQuietly(null, spillFile);
        }
    }

    private static void streamWithBackpressure(InputStream in, io.vertx.core.http.HttpServerResponse res) throws Exception {
        byte[] buf = new byte[STREAM_CHUNK_SIZE];
        while (true) {
            if (res.closed()) {
                break;
            }
            if (res.writeQueueFull()) {
                CompletableFuture<Void> drained = new CompletableFuture<>();
                res.drainHandler(v -> drained.complete(null));
                res.closeHandler(v -> drained.complete(null));
                if (res.writeQueueFull() && !res.closed()) {
                    drained.get(60, TimeUnit.SECONDS);
                }
                if (res.closed()) {
                    break;
                }
            }
            int read = in.read(buf);
            if (read == -1) {
                break;
            }
            byte[] slice = (read == buf.length) ? buf.clone() : Arrays.copyOf(buf, read);
            res.write(Buffer.buffer(slice));
        }
    }

    private static void closeQuietly(OutputStream out, Path file) {
        if (out != null) {
            try {
                out.close();
            } catch (Exception ignored) {
            }
        }
        if (file != null) {
            try {
                Files.deleteIfExists(file);
            } catch (Exception ignored) {
            }
        }
    }

    private HttpClient client() {
        HttpClient existing = httpClient;
        if (existing != null) {
            return existing;
        }
        synchronized (this) {
            if (httpClient == null) {
                HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
                buildTrustStoreSslContext().ifPresent(builder::sslContext);
                httpClient = builder.build();
            }
            return httpClient;
        }
    }

    private Optional<SSLContext> buildTrustStoreSslContext() {
        if (trustStoreFile == null || trustStoreFile.isEmpty() || trustStoreFile.get().isBlank()) {
            return Optional.empty();
        }
        Path path = Path.of(trustStoreFile.get().trim());
        if (!Files.isRegularFile(path)) {
            LOG.warn("Configured portal.trust-store-file not found at {}; using JVM default truststore", path);
            return Optional.empty();
        }
        try (InputStream in = Files.newInputStream(path)) {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(in, trustStorePassword.toCharArray());
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, tmf.getTrustManagers(), null);
            LOG.info("Loaded verified TLS truststore for gateway proxy from {}", path);
            return Optional.of(sc);
        } catch (Exception e) {
            throw new IllegalStateException("Failed loading portal TLS truststore " + path + ": " + e.getMessage(), e);
        }
    }

    private static void sendGatewayError(RoutingContext ctx, int status, String message) {
        if (ctx.response().ended()) {
            return;
        }
        byte[] bytes = new JsonObject()
                .put("ok", false)
                .put("status", status)
                .put("error", message)
                .encode()
                .getBytes(StandardCharsets.UTF_8);
        ctx.response()
                .setStatusCode(status)
                .putHeader("Content-Type", "application/json; charset=utf-8")
                .end(Buffer.buffer(bytes));
    }
}
