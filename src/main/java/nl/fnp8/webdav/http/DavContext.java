package nl.fnp8.webdav.http;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.vertx.core.buffer.Buffer;
import io.vertx.core.http.HttpServerResponse;
import io.vertx.ext.web.RoutingContext;
import nl.fnp8.webdav.audit.WebDavWireTapFilter;
import nl.fnp8.webdav.config.WebDavConfig;
import nl.fnp8.webdav.spi.DavException;
import nl.fnp8.webdav.spi.DavPath;
import nl.fnp8.webdav.spi.DavPrincipal;
import nl.fnp8.webdav.spi.DavRepository;
import nl.fnp8.webdav.spi.DavVersionRepository;

/**
 * Per-request WebDAV execution context handed to {@link WebDavMethodHandler} implementations.
 */
public final class DavContext {

    public static final DateTimeFormatter RFC_1123 = DateTimeFormatter.RFC_1123_DATE_TIME.withZone(ZoneOffset.UTC);
    private static final Pattern LOCK_TOKEN_PATTERN = Pattern.compile("<([^>]+)>");

    private final RoutingContext routingContext;
    private final DavPath path;
    private final DavPrincipal principal;
    private final DavRepository repository;
    private final WebDavConfig config;
    private final WebDavWireTapFilter wireTap;
    private final Buffer bufferedBody;
    private final Path streamedBodyFile;

    public DavContext(
            RoutingContext routingContext,
            DavPath path,
            DavPrincipal principal,
            DavRepository repository,
            WebDavConfig config,
            WebDavWireTapFilter wireTap,
            Buffer bufferedBody,
            Path streamedBodyFile
    ) {
        this.routingContext = routingContext;
        this.path = path;
        this.principal = principal;
        this.repository = repository;
        this.config = config;
        this.wireTap = wireTap;
        this.bufferedBody = bufferedBody;
        this.streamedBodyFile = streamedBodyFile;
    }

    public RoutingContext routingContext() {
        return routingContext;
    }

    public DavPath path() {
        return path;
    }

    public DavPrincipal principal() {
        return principal;
    }

    public DavRepository repository() {
        return repository;
    }

    public Optional<DavVersionRepository> versionRepository() {
        return repository instanceof DavVersionRepository vr ? Optional.of(vr) : Optional.empty();
    }

    public WebDavConfig config() {
        return config;
    }

    public String header(String name) {
        return routingContext.request().getHeader(name);
    }

    public String method() {
        return routingContext.request().method().name();
    }

    /**
     * Parses RFC 4918 {@code Depth} header: returns {@code 0}, {@code 1}, or {@code Integer.MAX_VALUE} for {@code infinity}.
     */
    public int depth(int defaultDepth) {
        String raw = header("Depth");
        if (raw == null || raw.isBlank()) {
            return defaultDepth;
        }
        return switch (raw.trim().toLowerCase()) {
            case "0" -> 0;
            case "1" -> 1;
            case "infinity" -> Integer.MAX_VALUE;
            default -> throw DavException.badRequest("Invalid Depth header: " + raw);
        };
    }

    /**
     * Parses RFC 4918 {@code Destination} header (absolute URI or path) into a normalized {@link DavPath}.
     */
    public DavPath destinationPath() {
        String raw = header("Destination");
        if (raw == null || raw.isBlank()) {
            throw DavException.badRequest("Missing Destination header");
        }
        try {
            URI uri = URI.create(raw.trim());
            String rawPath = uri.getRawPath();
            if (rawPath == null || rawPath.isBlank()) {
                throw DavException.badRequest("Destination header has no path: " + raw);
            }
            return DavPath.fromEncodedUriPath(rawPath);
        } catch (IllegalArgumentException e) {
            throw DavException.badRequest("Invalid Destination header: " + raw);
        }
    }

    /**
     * Parses RFC 4918 {@code Overwrite} header (default {@code true} per RFC 4918 §10.6).
     */
    public boolean overwrite() {
        String raw = header("Overwrite");
        if (raw == null || raw.isBlank()) {
            return true;
        }
        if ("T".equalsIgnoreCase(raw.trim())) {
            return true;
        }
        if ("F".equalsIgnoreCase(raw.trim())) {
            return false;
        }
        throw DavException.badRequest("Invalid Overwrite header: " + raw);
    }

    /**
     * Extracts all lock tokens submitted via {@code Lock-Token} or {@code If} headers.
     *
     * <p>Correctly handles RFC 4918 tagged-list {@code If} headers sent by Windows 11 Mini-Redirector, e.g.
     * {@code If: <http://localhost:8080/file.txt> (<opaquelocktoken:...>)}, by collecting all angle-bracketed
     * tokens and prioritizing non-HTTP URI tokens.
     */
    public Set<String> submittedLockTokens() {
        Set<String> tokens = new LinkedHashSet<>();
        extractTokens(header("Lock-Token"), tokens);
        extractTokens(header("If"), tokens);
        return tokens;
    }

    public Optional<String> submittedLockToken() {
        Set<String> tokens = submittedLockTokens();
        for (String t : tokens) {
            if (!t.startsWith("http://") && !t.startsWith("https://")) {
                return Optional.of(t);
            }
        }
        return tokens.stream().findFirst();
    }

    private static void extractTokens(String headerValue, Set<String> out) {
        if (headerValue == null || headerValue.isBlank()) {
            return;
        }
        Matcher m = LOCK_TOKEN_PATTERN.matcher(headerValue);
        boolean found = false;
        while (m.find()) {
            String candidate = stripAngleBrackets(m.group(1));
            if (!candidate.isEmpty()) {
                out.add(candidate);
                found = true;
            }
        }
        if (!found) {
            String plain = stripAngleBrackets(headerValue);
            if (!plain.isEmpty()) {
                out.add(plain);
            }
        }
    }

    private static String stripAngleBrackets(String value) {
        String s = value.trim();
        while (s.startsWith("<")) {
            s = s.substring(1).trim();
        }
        while (s.endsWith(">")) {
            s = s.substring(0, s.length() - 1).trim();
        }
        return s;
    }

    public String requestBodyAsString() {
        if (bufferedBody == null || bufferedBody.length() == 0) {
            return "";
        }
        return bufferedBody.toString(StandardCharsets.UTF_8);
    }

    public InputStream openRequestBodyStream() throws IOException {
        if (streamedBodyFile != null) {
            return Files.newInputStream(streamedBodyFile);
        }
        if (bufferedBody != null) {
            return new ByteArrayInputStream(bufferedBody.getBytes());
        }
        return InputStream.nullInputStream();
    }

    public long requestBodyLength() throws IOException {
        if (streamedBodyFile != null) {
            return Files.size(streamedBodyFile);
        }
        return bufferedBody != null ? bufferedBody.length() : 0L;
    }

    public HttpServerResponse response() {
        return routingContext.response();
    }

    public void sendStatus(int statusCode) {
        response().setStatusCode(statusCode).end();
    }

    public void sendXml(int statusCode, String xmlBody) {
        wireTap.recordResponseXml(routingContext, xmlBody);
        byte[] bytes = xmlBody.getBytes(StandardCharsets.UTF_8);
        response()
                .setStatusCode(statusCode)
                .putHeader("Content-Type", "application/xml; charset=utf-8")
                .putHeader("Content-Length", String.valueOf(bytes.length))
                .end(Buffer.buffer(bytes));
    }

    public static String formatHttpDate(Instant instant) {
        return instant == null ? "" : RFC_1123.format(instant);
    }
}
