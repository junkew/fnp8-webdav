package nl.ecm.portal;

import java.io.InputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collection;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.context.Context;
import io.vertx.core.buffer.Buffer;
import io.vertx.core.file.AsyncFile;
import io.vertx.core.file.OpenOptions;
import io.vertx.core.http.HttpMethod;
import io.vertx.core.json.JsonObject;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.RoutingContext;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Hardened Backend-for-Frontend (BFF) proxy in {@code ecm-admin-portal} that forwards
 * canonicalized {@code /api/v1/*} calls from the React SPA to {@code ecm-gateway-online} over
 * verified HTTPS with non-blocking upload streaming, bounded concurrency bulkhead, Same-Origin
 * CSRF validation, and client IP propagation.
 */
@ApplicationScoped
public class PortalGatewayProxy {

    private static final Logger LOG = LoggerFactory.getLogger(PortalGatewayProxy.class);
    private static final int STREAM_CHUNK_SIZE = 64 * 1024;
    private static final int IN_MEMORY_REQ_THRESHOLD = 1024 * 1024;
    private static final long MAX_UPLOAD_BYTES = 500L * 1024L * 1024L;
    private static final int MAX_CONCURRENT_PROXY_CALLS = 128;

    private static final Set<HttpMethod> ALLOWED_PROXY_METHODS = Set.of(
            HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT, HttpMethod.DELETE
    );
    private static final Set<String> FORWARDED_REQ_HEADERS = Set.of(
            "authorization", "content-type", "accept", "cookie", "x-wopi-dev-user",
            "traceparent", "tracestate"
    );
    private static final Set<String> FORWARDED_RES_HEADERS = Set.of(
            "content-type", "content-disposition", "content-security-policy",
            "set-cookie", "cache-control", "content-length", "retry-after"
    );

    @ConfigProperty(name = "portal.gateway-url", defaultValue = "https://localhost:8443")
    String gatewayUrl;

    @ConfigProperty(name = "portal.gateway-public-url")
    Optional<String> gatewayPublicUrl;

    @ConfigProperty(name = "portal.trust-store-file")
    Optional<String> trustStoreFile;

    @ConfigProperty(name = "portal.trust-store-password")
    Optional<String> trustStorePassword;

    private final ReentrantLock clientLock = new ReentrantLock();
    private final Semaphore bulkhead = new Semaphore(MAX_CONCURRENT_PROXY_CALLS, true);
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
            if (ctx.request().isSSL() || "https".equalsIgnoreCase(ctx.request().getHeader("X-Forwarded-Proto"))) {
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
                .putHeader("Location", normalizedPublicGatewayUrl() + "/wopi/oidc/login?returnTo=portal")
                .end());

        router.get("/portal/oidc/logout").order(10).handler(ctx -> ctx.response()
                .setStatusCode(302)
                .putHeader("Location", normalizedPublicGatewayUrl() + "/wopi/oidc/logout")
                .end());

        router.route("/api/v1/*").order(20).handler(this::proxyToGateway);

        LOG.info("ECM Admin Portal BFF initialized (forwarding /api/v1/* -> {})", normalizedGatewayUrl());
    }

    public String normalizedGatewayUrl() {
        String base = gatewayUrl == null ? "https://localhost:8443" : gatewayUrl.trim();
        return base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
    }

    public String normalizedPublicGatewayUrl() {
        if (gatewayPublicUrl.isPresent() && !gatewayPublicUrl.get().isBlank()) {
            String base = gatewayPublicUrl.get().trim();
            return base.endsWith("/") ? base.substring(0, base.length() - 1) : base;
        }
        return normalizedGatewayUrl();
    }

    private void proxyToGateway(RoutingContext ctx) {
        HttpMethod method = ctx.request().method();
        if (!ALLOWED_PROXY_METHODS.contains(method)) {
            sendGatewayError(ctx, 405, "HTTP method not allowed on /api/v1/* proxy");
            return;
        }

        if (isMutatingMethod(method) && !isSameOriginMutation(ctx)) {
            LOG.warn("Blocked cross-origin CSRF mutation on portal proxy: {} {}", method, ctx.request().path());
            sendGatewayError(ctx, 403, "Cross-origin mutation rejected by CSRF protection");
            return;
        }

        String sanitizedUri;
        try {
            sanitizedUri = validateAndCanonicalizeApiUri(ctx.request().uri());
        } catch (IllegalArgumentException e) {
            LOG.warn("Blocked unsafe proxy URI '{}': {}", ctx.request().uri(), e.getMessage());
            sendGatewayError(ctx, 400, "Invalid API URI");
            return;
        }

        if (ctx.request().isEnded()) {
            dispatchForward(ctx, sanitizedUri, new byte[0], null);
            return;
        }

        // Stream large uploads directly to AsyncFile without blocking the Vert.x event loop
        String contentLengthHeader = ctx.request().getHeader("Content-Length");
        long declaredLength = parseContentLength(contentLengthHeader);
        if (declaredLength > MAX_UPLOAD_BYTES) {
            sendGatewayError(ctx, 413, "Upload exceeds maximum allowed size of " + MAX_UPLOAD_BYTES + " bytes");
            return;
        }

        if (declaredLength > IN_MEMORY_REQ_THRESHOLD || (method == HttpMethod.PUT && declaredLength < 0)) {
            streamUploadViaAsyncFile(ctx, sanitizedUri);
            return;
        }

        Buffer acc = Buffer.buffer();
        AtomicBoolean overflowed = new AtomicBoolean(false);
        ctx.request()
                .exceptionHandler(err -> sendGatewayError(ctx, 400, "Failed to read request body"))
                .handler(chunk -> {
                    if (overflowed.get()) {
                        return;
                    }
                    if (acc.length() + chunk.length() > IN_MEMORY_REQ_THRESHOLD) {
                        overflowed.set(true);
                        ctx.request().pause();
                        sendGatewayError(ctx, 413, "JSON/API request body exceeds in-memory threshold; use PUT with Content-Length for large uploads");
                        return;
                    }
                    acc.appendBuffer(chunk);
                })
                .endHandler(v -> {
                    if (!overflowed.get()) {
                        dispatchForward(ctx, sanitizedUri, acc.getBytes(), null);
                    }
                })
                .resume();
    }

    private void streamUploadViaAsyncFile(RoutingContext ctx, String sanitizedUri) {
        ctx.request().pause();
        ctx.vertx().fileSystem().createTempFile("ecm-portal-proxy-", ".tmp")
                .onFailure(err -> sendGatewayError(ctx, 500, "Failed allocating upload buffer"))
                .onSuccess(tempPathStr -> {
                    Path tempPath = Path.of(tempPathStr);
                    OpenOptions opts = new OpenOptions().setWrite(true).setTruncateExisting(true);
                    ctx.vertx().fileSystem().open(tempPathStr, opts)
                            .onFailure(err -> {
                                deleteQuietly(ctx, tempPath);
                                sendGatewayError(ctx, 500, "Failed opening upload buffer");
                            })
                            .onSuccess(asyncFile -> pipeRequestToAsyncFile(ctx, sanitizedUri, tempPath, asyncFile));
                });
    }

    private void pipeRequestToAsyncFile(
            RoutingContext ctx,
            String sanitizedUri,
            Path tempPath,
            AsyncFile asyncFile
    ) {
        AtomicLong totalBytes = new AtomicLong(0L);
        AtomicBoolean aborted = new AtomicBoolean(false);
        ctx.request()
                .exceptionHandler(err -> {
                    if (aborted.compareAndSet(false, true)) {
                        asyncFile.close().onComplete(v -> deleteQuietly(ctx, tempPath));
                        sendGatewayError(ctx, 400, "Failed streaming upload body");
                    }
                })
                .handler(chunk -> {
                    if (aborted.get()) {
                        return;
                    }
                    if (totalBytes.addAndGet(chunk.length()) > MAX_UPLOAD_BYTES) {
                        if (aborted.compareAndSet(false, true)) {
                            ctx.request().pause();
                            asyncFile.close().onComplete(v -> deleteQuietly(ctx, tempPath));
                            sendGatewayError(ctx, 413, "Upload exceeds maximum size of " + MAX_UPLOAD_BYTES + " bytes");
                        }
                        return;
                    }
                    asyncFile.write(chunk);
                    if (asyncFile.writeQueueFull()) {
                        ctx.request().pause();
                        asyncFile.drainHandler(v -> ctx.request().resume());
                    }
                })
                .endHandler(v -> {
                    if (aborted.get()) {
                        return;
                    }
                    asyncFile.flush().compose(f -> asyncFile.close())
                            .onFailure(err -> {
                                deleteQuietly(ctx, tempPath);
                                sendGatewayError(ctx, 500, "Failed finalizing upload buffer");
                            })
                            .onSuccess(closed -> dispatchForward(ctx, sanitizedUri, null, tempPath));
                })
                .resume();
    }

    private void dispatchForward(RoutingContext ctx, String sanitizedUri, byte[] bodyBytes, Path spillFile) {
        if (!bulkhead.tryAcquire()) {
            deleteQuietly(ctx, spillFile);
            ctx.response().putHeader("Retry-After", "2");
            sendGatewayError(ctx, 503, "Portal proxy busy: concurrency limit reached");
            return;
        }
        Thread.ofVirtual().name("portal-proxy-").start(() -> {
            try {
                forward(ctx, sanitizedUri, bodyBytes, spillFile);
            } finally {
                bulkhead.release();
            }
        });
    }

    private void forward(RoutingContext ctx, String sanitizedUri, byte[] bodyBytes, Path spillFile) {
        try {
            URI target = URI.create(normalizedGatewayUrl() + sanitizedUri);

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
                    .method(ctx.request().method().name(), publisher)
                    .header("X-Requested-With", "ECM-Admin-Portal");

            for (var entry : ctx.request().headers()) {
                String lower = entry.getKey().toLowerCase(Locale.ROOT);
                if (FORWARDED_REQ_HEADERS.contains(lower)) {
                    reqBuilder.header(entry.getKey(), entry.getValue());
                }
            }
            // Propagate W3C OpenTelemetry trace context (traceparent/tracestate) BFF -> Gateway
            GlobalOpenTelemetry.getPropagators().getTextMapPropagator()
                    .inject(Context.current(), reqBuilder, HttpRequest.Builder::header);

            // Propagate real browser client IP so per-IP gateway rate limiting & alerts isolate portal users
            String forwardedFor = buildForwardedFor(ctx);
            if (forwardedFor != null && !forwardedFor.isBlank()) {
                reqBuilder.header("X-Forwarded-For", forwardedFor);
            }

            HttpResponse<InputStream> upstream = client().send(reqBuilder.build(), HttpResponse.BodyHandlers.ofInputStream());
            var resp = ctx.response().setStatusCode(upstream.statusCode());
            String contentType = upstream.headers().firstValue("content-type").orElse("");
            String clientAcceptEnc = ctx.request().getHeader("Accept-Encoding");
            boolean allowGzip = clientAcceptEnc != null && clientAcceptEnc.toLowerCase(Locale.ROOT).contains("gzip")
                    && (contentType.contains("application/json") || contentType.contains("text/"));
            boolean hasContentLength = false;
            for (var entry : upstream.headers().map().entrySet()) {
                String lower = entry.getKey().toLowerCase(Locale.ROOT);
                if (FORWARDED_RES_HEADERS.contains(lower)) {
                    if ("content-length".equals(lower)) {
                        if (allowGzip) {
                            continue;
                        }
                        hasContentLength = true;
                    }
                    if ("content-security-policy".equals(lower)) {
                        // Replace global portal CSP instead of appending duplicate CSP headers
                        if (!entry.getValue().isEmpty()) {
                            resp.putHeader("Content-Security-Policy", entry.getValue().get(0));
                        }
                        continue;
                    }
                    for (String v : entry.getValue()) {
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
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            LOG.warn("Portal proxy interrupted reaching gateway at {}: {}", normalizedGatewayUrl(), e.getMessage());
            sendGatewayError(ctx, 502, "ECM Gateway is momenteel niet bereikbaar vanuit het Admin Portal.");
        } catch (Exception e) {
            LOG.warn("Portal proxy could not reach gateway at {}: {}", normalizedGatewayUrl(), e.getMessage());
            sendGatewayError(ctx, 502, "ECM Gateway is momenteel niet bereikbaar vanuit het Admin Portal.");
        } finally {
            deleteQuietly(ctx, spillFile);
        }
    }

    /**
     * Strictly validates and canonicalizes incoming {@code /api/v1/*} URIs to prevent path-traversal
     * or matrix-parameter proxy escapes (e.g. {@code /api/v1/%2e%2e/wopi/...}).
     */
    static String validateAndCanonicalizeApiUri(String rawUri) {
        if (rawUri == null || rawUri.isBlank()) {
            throw new IllegalArgumentException("Empty URI");
        }
        if (rawUri.indexOf('#') >= 0 || rawUri.indexOf('\0') >= 0 || rawUri.indexOf('\\') >= 0) {
            throw new IllegalArgumentException("Disallowed character in URI");
        }
        for (int i = 0; i < rawUri.length(); i++) {
            char c = rawUri.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                throw new IllegalArgumentException("Control character in URI");
            }
        }
        int qIdx = rawUri.indexOf('?');
        String rawPath = qIdx >= 0 ? rawUri.substring(0, qIdx) : rawUri;
        String rawQuery = qIdx >= 0 ? rawUri.substring(qIdx + 1) : null;

        String decodedPath = URLDecoder.decode(rawPath.replace("+", "%2B"), StandardCharsets.UTF_8);
        if (decodedPath.contains("\\") || decodedPath.contains(";") || decodedPath.indexOf('\0') >= 0) {
            throw new IllegalArgumentException("Disallowed encoded path sequence");
        }
        for (String seg : decodedPath.split("/")) {
            if ("..".equals(seg) || ".".equals(seg)) {
                throw new IllegalArgumentException("Path traversal segment rejected");
            }
        }
        URI normalized = URI.create(rawPath).normalize();
        String normPath = normalized.getRawPath();
        if (normPath == null || !normPath.startsWith("/api/v1/")) {
            throw new IllegalArgumentException("URI escapes /api/v1/ prefix");
        }
        return rawQuery != null ? normPath + "?" + rawQuery : normPath;
    }

    private static boolean isMutatingMethod(HttpMethod method) {
        return method == HttpMethod.POST || method == HttpMethod.PUT
                || method == HttpMethod.DELETE || method == HttpMethod.PATCH;
    }

    private static boolean isSameOriginMutation(RoutingContext ctx) {
        String host = ctx.request().authority() != null && ctx.request().authority().host() != null
                ? (ctx.request().authority().port() > 0
                        ? ctx.request().authority().host() + ":" + ctx.request().authority().port()
                        : ctx.request().authority().host())
                : ctx.request().getHeader("Host");
        if (host == null || host.isBlank()) {
            return false;
        }
        boolean secure = ctx.request().isSSL() || "https".equalsIgnoreCase(ctx.request().getHeader("X-Forwarded-Proto"));
        String expectedAuthority = normalizeAuthority(host, secure);

        String origin = ctx.request().getHeader("Origin");
        if (origin != null && !origin.isBlank()) {
            if ("null".equalsIgnoreCase(origin.trim())) {
                return false;
            }
            return matchesAuthority(origin.trim(), expectedAuthority);
        }
        String referer = ctx.request().getHeader("Referer");
        if (referer != null && !referer.isBlank()) {
            return matchesAuthority(referer.trim(), expectedAuthority);
        }
        return ctx.request().getCookie("FNP8_WOPI_SID") == null;
    }

    private static boolean matchesAuthority(String url, String expectedAuthority) {
        try {
            URI uri = URI.create(url);
            if (uri.getHost() == null || uri.getScheme() == null) {
                return false;
            }
            int port = uri.getPort() > 0 ? uri.getPort() : ("https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80);
            String actual = uri.getHost().toLowerCase(Locale.ROOT) + ":" + port;
            return actual.equals(expectedAuthority);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static String normalizeAuthority(String hostHeader, boolean secure) {
        String trimmed = hostHeader.trim().toLowerCase(Locale.ROOT);
        int defaultPort = secure ? 443 : 80;
        if (trimmed.contains(":")) {
            return trimmed;
        }
        return trimmed + ":" + defaultPort;
    }

    private static String buildForwardedFor(RoutingContext ctx) {
        String peer = ctx.request().remoteAddress() != null ? ctx.request().remoteAddress().hostAddress() : null;
        String existing = ctx.request().getHeader("X-Forwarded-For");
        if (existing != null && !existing.isBlank() && peer != null && !peer.isBlank()) {
            return existing.trim() + ", " + peer;
        }
        return peer != null && !peer.isBlank() ? peer : existing;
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

    private static void deleteQuietly(RoutingContext ctx, Path file) {
        if (file == null) {
            return;
        }
        try {
            if (ctx != null && ctx.vertx() != null) {
                ctx.vertx().fileSystem().delete(file.toString());
            } else {
                Files.deleteIfExists(file);
            }
        } catch (Exception ignored) {
        }
    }

    private HttpClient client() {
        HttpClient existing = httpClient;
        if (existing != null) {
            return existing;
        }
        clientLock.lock();
        try {
            if (httpClient == null) {
                HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
                buildTrustStoreSslContext().ifPresent(builder::sslContext);
                httpClient = builder.build();
            }
            return httpClient;
        } finally {
            clientLock.unlock();
        }
    }

    @PreDestroy
    void closeClient() {
        HttpClient existing = httpClient;
        httpClient = null;
        if (existing != null) {
            existing.close();
        }
    }

    private Optional<SSLContext> buildTrustStoreSslContext() {
        if (trustStoreFile.isEmpty() || trustStoreFile.get().isBlank()) {
            return Optional.empty();
        }
        Path path = Path.of(trustStoreFile.get().trim());
        if (!Files.isRegularFile(path)) {
            throw new IllegalStateException("Configured portal.trust-store-file does not exist: " + path);
        }
        try (InputStream in = Files.newInputStream(path)) {
            String lower = path.getFileName().toString().toLowerCase(Locale.ROOT);
            KeyStore ks;
            if (lower.endsWith(".pem") || lower.endsWith(".crt") || lower.endsWith(".cer")) {
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                Collection<? extends Certificate> certs = cf.generateCertificates(in);
                ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                int idx = 0;
                for (Certificate cert : certs) {
                    ks.setCertificateEntry("portal-ca-" + (idx++), cert);
                }
            } else {
                ks = KeyStore.getInstance("PKCS12");
                char[] pass = trustStorePassword.isPresent()
                        ? trustStorePassword.get().toCharArray()
                        : new char[0];
                ks.load(in, pass);
            }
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
        if (ctx.response().headWritten()) {
            try {
                ctx.response().reset();
            } catch (Exception ignored) {
                var conn = ctx.request().connection();
                if (conn != null) {
                    conn.close();
                }
            }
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
