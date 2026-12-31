package nl.ecm.gateway.protocol.webdav;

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
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DavVersionRepository;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.observability.GatewayWireTapFilter;
import nl.ecm.gateway.protocol.http.TempFileUploadStreamer;

/**
 * Per-request WebDAV execution context handed to {@link WebDavMethodHandler} implementations.
 */
public final class DavContext {

    public static final DateTimeFormatter RFC_1123 = DateTimeFormatter.RFC_1123_DATE_TIME.withZone(ZoneOffset.UTC);
    private static final Pattern LOCK_TOKEN_PATTERN = Pattern.compile("<([^>]+)>");
    private static final Pattern NEGATED_LOCK_TOKEN_PATTERN = Pattern.compile(
            "(?i)\\bNot\\s+<([^>]+)>");

    private final RoutingContext routingContext;
    private final DavPath path;
    private final GatewayPrincipal principal;
    private final FilteringDavRepository repository;
    private final GatewayConfig config;
    private final GatewayWireTapFilter wireTap;
    private final Buffer bufferedBody;
    private final Path streamedBodyFile;
    private final TempFileUploadStreamer.StreamedFile directStagedChunk;

    public DavContext(
            RoutingContext routingContext,
            DavPath path,
            GatewayPrincipal principal,
            FilteringDavRepository repository,
            GatewayConfig config,
            GatewayWireTapFilter wireTap,
            Buffer bufferedBody,
            Path streamedBodyFile
    ) {
        this(routingContext, path, principal, repository, config, wireTap, bufferedBody, streamedBodyFile, null);
    }

    public DavContext(
            RoutingContext routingContext,
            DavPath path,
            GatewayPrincipal principal,
            FilteringDavRepository repository,
            GatewayConfig config,
            GatewayWireTapFilter wireTap,
            Buffer bufferedBody,
            Path streamedBodyFile,
            TempFileUploadStreamer.StreamedFile directStagedChunk
    ) {
        this.routingContext = routingContext;
        this.path = path;
        this.principal = principal;
        this.repository = repository;
        this.config = config;
        this.wireTap = wireTap;
        this.bufferedBody = bufferedBody;
        this.streamedBodyFile = streamedBodyFile;
        this.directStagedChunk = directStagedChunk;
    }

    public RoutingContext routingContext() {
        return routingContext;
    }

    public void putAttribute(String key, Object value) {
        routingContext.put(key, value);
    }

    public <T> T attribute(String key) {
        return routingContext.get(key);
    }

    public DavContext putHeader(String name, String value) {
        response().putHeader(name, value);
        return this;
    }

    public DavPath path() {
        return path;
    }

    public GatewayPrincipal principal() {
        return principal;
    }

    public DavRepository repository() {
        return repository;
    }

    public Optional<DavVersionRepository> versionRepository() {
        return repository.supportsVersioning() ? Optional.of(repository) : Optional.empty();
    }

    public GatewayConfig config() {
        return config;
    }

    public String header(String name) {
        return routingContext.request().getHeader(name);
    }

    public String method() {
        return routingContext.request().method().name();
    }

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

    public DavPath destinationPath() {
        String raw = header("Destination");
        if (raw == null || raw.isBlank()) {
            throw DavException.badRequest("Missing Destination header");
        }
        String trimmed = raw.trim();
        if (trimmed.indexOf('#') >= 0) {
            throw DavException.badRequest("URL fragment (#...) is not allowed in Destination header");
        }
        try {
            URI uri = URI.create(trimmed);
            if (uri.getRawFragment() != null) {
                throw DavException.badRequest("URL fragment (#...) is not allowed in Destination header");
            }
            if (uri.getRawUserInfo() != null) {
                throw DavException.badRequest("Userinfo is not allowed in Destination header");
            }
            if (uri.getScheme() != null
                    && !"http".equalsIgnoreCase(uri.getScheme())
                    && !"https".equalsIgnoreCase(uri.getScheme())) {
                throw DavException.badRequest("Unsupported scheme in Destination header: " + uri.getScheme());
            }
            if (uri.getHost() != null) {
                validateDestinationHostMatchesRequest(uri);
            }
            String rawPath = uri.getRawPath();
            if (rawPath == null || rawPath.isBlank()) {
                throw DavException.badRequest("Destination header has no path: " + raw);
            }
            return DavPath.fromEncodedUriPath(rawPath);
        } catch (IllegalArgumentException e) {
            throw DavException.badRequest("Invalid Destination header: " + raw);
        }
    }

    private void validateDestinationHostMatchesRequest(URI destUri) {
        String reqHost = nl.ecm.gateway.security.RedirectUrlValidator.resolveRequestAuthority(routingContext);
        if (reqHost == null || reqHost.isBlank()) {
            throw DavException.badRequest("Missing Host header for Destination validation");
        }
        boolean trustForwarded = config != null && config.security() != null && config.security().trustForwardedHeaders();
        boolean reqSecure = nl.ecm.gateway.security.TransportSecurityFilter.isSecureRequest(routingContext, trustForwarded);
        String expectedScheme = reqSecure ? "https" : "http";

        String reqAuthority = reqHost.trim().toLowerCase(java.util.Locale.ROOT);
        int reqColon = reqAuthority.lastIndexOf(':');
        String expectedHost = (reqColon > 0 && !reqAuthority.endsWith("]"))
                ? reqAuthority.substring(0, reqColon)
                : reqAuthority;
        int expectedPort = (reqColon > 0 && !reqAuthority.endsWith("]"))
                ? parsePortOrDefault(reqAuthority.substring(reqColon + 1), reqSecure ? 443 : 80)
                : (reqSecure ? 443 : 80);

        String destScheme = destUri.getScheme() == null ? "" : destUri.getScheme().toLowerCase(java.util.Locale.ROOT);
        String destHost = destUri.getHost().toLowerCase(java.util.Locale.ROOT);
        int destPort = destUri.getPort() > 0
                ? destUri.getPort()
                : ("https".equals(destScheme) ? 443 : 80);

        if (!destScheme.equals(expectedScheme) || !destHost.equals(expectedHost) || destPort != expectedPort) {
            throw DavException.badRequest(
                    "Cross-origin Destination host '" + destScheme + "://" + destHost + ":" + destPort
                            + "' does not match request origin"
            );
        }
    }

    private static int parsePortOrDefault(String portStr, int fallback) {
        try {
            return Integer.parseInt(portStr);
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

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

    public Set<String> submittedLockTokens() {
        Set<String> tokens = new LinkedHashSet<>();
        extractTokens(header("Lock-Token"), tokens, false);
        extractTokens(header("If"), tokens, true);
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

    static void extractTokens(String headerValue, Set<String> out, boolean honorNotClauses) {
        if (headerValue == null || headerValue.isBlank()) {
            return;
        }
        String effective = honorNotClauses
                ? NEGATED_LOCK_TOKEN_PATTERN.matcher(headerValue).replaceAll(" ")
                : headerValue;
        Matcher m = LOCK_TOKEN_PATTERN.matcher(effective);
        boolean found = false;
        while (m.find()) {
            String candidate = stripAngleBrackets(m.group(1));
            if (!candidate.isEmpty()) {
                out.add(candidate);
                found = true;
            }
        }
        if (!found && !honorNotClauses) {
            String plain = stripAngleBrackets(effective);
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

    public Optional<Path> streamedBodyFile() {
        return Optional.ofNullable(streamedBodyFile);
    }

    public Optional<TempFileUploadStreamer.StreamedFile> directStagedChunk() {
        return Optional.ofNullable(directStagedChunk);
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
        var resp = response()
                .setStatusCode(statusCode)
                .putHeader("Content-Type", "application/xml; charset=utf-8");
        String acceptEncoding = header("Accept-Encoding");
        if (bytes.length >= 1024 && acceptEncoding != null && acceptEncoding.toLowerCase().contains("gzip")) {
            resp.headers().remove("Content-Encoding");
        } else {
            resp.putHeader("Content-Length", String.valueOf(bytes.length));
        }
        resp.end(Buffer.buffer(bytes));
    }

    public static String formatHttpDate(Instant instant) {
        return instant == null ? "" : RFC_1123.format(instant);
    }
}
