package nl.ecm.gateway.protocol.webdav;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.vertx.core.Vertx;
import io.vertx.core.http.HttpMethod;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.core.service.VirtualThreadExecutor;
import nl.ecm.gateway.core.upload.AssembledUpload;
import nl.ecm.gateway.core.upload.ChunkTransfer;
import nl.ecm.gateway.core.upload.ChunkedUploadStore;
import nl.ecm.gateway.core.upload.UploadedChunk;
import nl.ecm.gateway.protocol.webdav.props.PropertyResolver;
import nl.ecm.gateway.protocol.webdav.xml.MultiStatusWriter;
import nl.ecm.gateway.protocol.webdav.xml.MultiStatusWriter.PropfindEntry;
import nl.ecm.gateway.protocol.webdav.xml.PropfindRequest;
import nl.ecm.gateway.security.WebDavRbacEnforcer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Nextcloud/ownCloud-style WebDAV chunked upload handler for {@code /dav/uploads/{user}/{transfer-id}}.
 *
 * <p>Lifecycle:
 * <ol>
 *   <li>{@code MKCOL /dav/uploads/{user}/{transfer-id}} (optional {@code OC-Total-Length} /
 *       {@code X-Upload-Total-Size} and {@code OC-Checksum} / {@code X-Checksum-SHA256})</li>
 *   <li>{@code PUT /dav/uploads/{user}/{transfer-id}/{chunk-name}} (parallel or sequential, retry-safe)</li>
 *   <li>{@code PROPFIND /dav/uploads/{user}/{transfer-id}} (RFC 4918 {@code 207 Multi-Status} for resume)</li>
 *   <li>{@code MOVE /dav/uploads/{user}/{transfer-id}/.file} with {@code Destination} pointing to either
 *       a direct gateway path ({@code https://host/path/to/file.zip}) or Nextcloud-style path
 *       ({@code https://host/dav/files/{user}/path/to/file.zip})</li>
 *   <li>{@code DELETE /dav/uploads/{user}/{transfer-id}} (or individual chunk) to abort and reclaim staging</li>
 * </ol>
 */
@ApplicationScoped
public class WebDavChunkedUploadHandler {

    private static final Logger LOG = LoggerFactory.getLogger(WebDavChunkedUploadHandler.class);
    private static final String NEXTCLOUD_FILES_PREFIX = "/dav/files";
    private static final String VIRTUAL_ASSEMBLY_TARGET = ".file";
    private static final long CLEANUP_INTERVAL_MS = 15L * 60L * 1000L;

    private enum Level {
        ROOT,
        USER_ROOT,
        TRANSFER,
        CHUNK,
        VIRTUAL_FILE
    }

    private record ParsedStagingPath(Level level, String userId, String transferId, String chunkName) {
    }

    @Inject
    GatewayConfig config;

    @Inject
    ChunkedUploadStore store;

    @Inject
    PropertyResolver propertyResolver;

    @Inject
    LockManager lockManager;

    @Inject
    WebDavRbacEnforcer rbacEnforcer;

    @Inject
    Vertx vertx;

    @Inject
    VirtualThreadExecutor virtualThreads;

    private long cleanupTimerId = -1L;

    @PostConstruct
    void init() {
        if (vertx != null && isEnabled()) {
            cleanupTimerId = vertx.setPeriodic(CLEANUP_INTERVAL_MS, id -> {
                if (virtualThreads != null) {
                    virtualThreads.execute(store::purgeExpired, () -> {
                    });
                }
            });
        }
    }

    @PreDestroy
    void shutdown() {
        if (vertx != null && cleanupTimerId >= 0L) {
            vertx.cancelTimer(cleanupTimerId);
            cleanupTimerId = -1L;
        }
    }

    public boolean isEnabled() {
        return config != null
                && config.webdav() != null
                && config.webdav().chunkedUploads() != null
                && config.webdav().chunkedUploads().enabled();
    }

    public String normalizedStagingPrefix() {
        String raw = config != null
                && config.webdav() != null
                && config.webdav().chunkedUploads() != null
                ? config.webdav().chunkedUploads().stagingPrefix()
                : "/dav/uploads";
        if (raw == null || raw.isBlank()) {
            return "/dav/uploads";
        }
        return DavPath.of(raw).value();
    }

    public long maxChunkBytes() {
        if (config != null && config.webdav() != null && config.webdav().chunkedUploads() != null) {
            long configured = config.webdav().chunkedUploads().maxChunkBytes();
            if (configured > 0L) {
                return configured;
            }
        }
        return 100L * 1024L * 1024L;
    }

    public boolean isStagingPath(String rawUriPath) {
        if (!isEnabled() || rawUriPath == null || rawUriPath.isBlank()) {
            return false;
        }
        try {
            return isStagingPath(DavPath.fromEncodedUriPath(rawUriPath));
        } catch (DavException invalid) {
            return false;
        }
    }

    public boolean isStagingPath(DavPath path) {
        if (!isEnabled() || path == null) {
            return false;
        }
        String prefix = normalizedStagingPrefix();
        String val = path.value();
        return val.equals(prefix) || val.startsWith(prefix + "/");
    }

    public java.util.Optional<ChunkedUploadStore.PreparedChunkPart> tryPrepareDirectChunkPart(
            DavPath path,
            GatewayPrincipal principal,
            long declaredContentLength
    ) {
        if (!isStagingPath(path) || principal == null || principal.userId() == null || principal.userId().isBlank()) {
            return java.util.Optional.empty();
        }
        ParsedStagingPath parsed;
        try {
            parsed = parsePath(path);
        } catch (DavException ignored) {
            return java.util.Optional.empty();
        }
        if (parsed.level() != Level.CHUNK) {
            return java.util.Optional.empty();
        }
        assertOwnerMatches(parsed.userId(), principal);
        return store.prepareDirectChunkPart(
                principal.userId(),
                parsed.transferId(),
                parsed.chunkName(),
                declaredContentLength
        );
    }

    public void handle(DavContext ctx) throws IOException {
        ParsedStagingPath parsed = parsePath(ctx.path());
        String method = ctx.method().toUpperCase(Locale.ROOT);

        if ("OPTIONS".equals(method)) {
            handleOptions(ctx);
            return;
        }

        if (parsed.level() != Level.ROOT) {
            assertOwnerMatches(parsed.userId(), ctx.principal());
        }

        switch (method) {
            case "MKCOL" -> handleMkcol(ctx, parsed);
            case "PUT" -> handlePutChunk(ctx, parsed);
            case "PROPFIND" -> handlePropfind(ctx, parsed);
            case "HEAD" -> handleHead(ctx, parsed);
            case "MOVE" -> handleMoveAssemble(ctx, parsed);
            case "DELETE" -> handleDelete(ctx, parsed);
            default -> throw DavException.methodNotAllowed(
                    "HTTP method " + method + " is not supported on chunked upload staging paths");
        }
    }

    private void handleOptions(DavContext ctx) {
        ctx.response()
                .setStatusCode(200)
                .putHeader("Allow", "OPTIONS, MKCOL, PUT, PROPFIND, HEAD, MOVE, DELETE")
                .putHeader("Public", "OPTIONS, MKCOL, PUT, PROPFIND, HEAD, MOVE, DELETE")
                .putHeader("DAV", "1, 2")
                .putHeader("OC-Chunked", "1")
                .putHeader("X-ECM-Chunked-Upload-Prefix", normalizedStagingPrefix())
                .putHeader("Content-Length", "0")
                .end();
    }

    private void handleMkcol(DavContext ctx, ParsedStagingPath parsed) {
        if (parsed.level() == Level.USER_ROOT || parsed.level() == Level.ROOT) {
            throw DavException.methodNotAllowed("Collection already exists: " + ctx.path());
        }
        if (parsed.level() != Level.TRANSFER) {
            throw DavException.methodNotAllowed(
                    "MKCOL is only supported at " + normalizedStagingPrefix() + "/{user}/{transfer-id}");
        }

        long expectedTotalLength = parseExpectedTotalLength(ctx);
        String expectedChecksum = parseExpectedChecksum(ctx);
        String contentType = parseUploadContentType(ctx);

        ChunkTransfer created = store.createTransfer(
                ctx.principal().userId(),
                parsed.transferId(),
                expectedTotalLength,
                expectedChecksum,
                contentType
        );
        ctx.response()
                .setStatusCode(201)
                .putHeader("X-ECM-Upload-Transfer-Id", created.transferId())
                .putHeader("X-ECM-Upload-Expires", created.expiresAt().toString())
                .end();
    }

    private void handlePutChunk(DavContext ctx, ParsedStagingPath parsed) {
        if (parsed.level() == Level.VIRTUAL_FILE) {
            throw DavException.methodNotAllowed(
                    "Cannot PUT directly to '.file'; upload numbered chunks and assemble with MOVE");
        }
        if (parsed.level() != Level.CHUNK) {
            throw DavException.methodNotAllowed(
                    "PUT is only supported at " + normalizedStagingPrefix() + "/{user}/{transfer-id}/{chunk-name}");
        }

        ChunkedUploadStore.PutChunkResult result = ctx.directStagedChunk()
                .map(direct -> store.commitDirectChunkPart(
                        ctx.principal().userId(),
                        parsed.transferId(),
                        parsed.chunkName(),
                        direct.path(),
                        direct.bytesWritten(),
                        direct.sha256Hex()
                ))
                .orElseGet(() -> store.putChunk(
                        ctx.principal().userId(),
                        parsed.transferId(),
                        parsed.chunkName(),
                        ctx.streamedBodyFile().orElse(null)
                ));
        UploadedChunk chunk = result.chunk();
        var res = ctx.response()
                .setStatusCode(result.created() ? 201 : 204)
                .putHeader("ETag", chunk.etag());
        if (chunk.sha256Hex() != null && !chunk.sha256Hex().isBlank()) {
            res.putHeader("X-ECM-Chunk-SHA256", chunk.sha256Hex());
        }
        res.end();
    }

    private void handleHead(DavContext ctx, ParsedStagingPath parsed) {
        switch (parsed.level()) {
            case TRANSFER -> {
                ChunkTransfer transfer = store.findTransfer(ctx.principal().userId(), parsed.transferId())
                        .orElseThrow(() -> DavException.notFound("Chunk upload transfer not found: " + ctx.path()));
                ctx.response()
                        .setStatusCode(200)
                        .putHeader("Last-Modified", DavContext.formatHttpDate(transfer.lastModifiedAt()))
                        .putHeader("Content-Length", "0")
                        .end();
            }
            case CHUNK -> {
                UploadedChunk chunk = store.findChunk(ctx.principal().userId(), parsed.transferId(), parsed.chunkName())
                        .orElseThrow(() -> DavException.notFound("Chunk not found: " + ctx.path()));
                ctx.response()
                        .setStatusCode(200)
                        .putHeader("Content-Type", "application/octet-stream")
                        .putHeader("Content-Length", String.valueOf(chunk.sizeBytes()))
                        .putHeader("ETag", chunk.etag())
                        .putHeader("Last-Modified", DavContext.formatHttpDate(chunk.lastModifiedAt()))
                        .end();
            }
            default -> throw DavException.notFound("Resource not found: " + ctx.path());
        }
    }

    private void handlePropfind(DavContext ctx, ParsedStagingPath parsed) {
        PropfindRequest request = PropfindRequest.parse(ctx.requestBodyAsString());
        int depth = ctx.depth(1);
        if (depth == Integer.MAX_VALUE && !ctx.config().security().allowInfinityPropfind()) {
            throw DavException.forbidden("PROPFIND Depth: infinity is disabled for security", "propfind-finite-depth");
        }

        String prefix = normalizedStagingPrefix();
        List<PropfindEntry> entries = new ArrayList<>();
        Instant now = Instant.now();

        switch (parsed.level()) {
            case ROOT -> {
                DavCollection rootCol = stagingCollection(DavPath.of(prefix), "uploads", now, now);
                entries.add(toEntry(rootCol, request));
                if (depth >= 1) {
                    DavPath userPath = DavPath.of(prefix).resolve(ctx.principal().userId());
                    entries.add(toEntry(stagingCollection(userPath, ctx.principal().userId(), now, now), request));
                }
            }
            case USER_ROOT -> {
                DavPath userPath = DavPath.of(prefix).resolve(parsed.userId());
                entries.add(toEntry(stagingCollection(userPath, parsed.userId(), now, now), request));
                if (depth >= 1) {
                    for (ChunkTransfer tx : store.listTransfers(ctx.principal().userId())) {
                        DavPath txPath = userPath.resolve(tx.transferId());
                        entries.add(toEntry(
                                stagingCollection(txPath, tx.transferId(), tx.createdAt(), tx.lastModifiedAt()),
                                request
                        ));
                    }
                }
            }
            case TRANSFER -> {
                ChunkTransfer tx = store.findTransfer(ctx.principal().userId(), parsed.transferId())
                        .orElseThrow(() -> DavException.notFound("Chunk upload transfer not found: " + ctx.path()));
                DavPath txPath = DavPath.of(prefix).resolve(parsed.userId()).resolve(tx.transferId());
                entries.add(toEntry(
                        stagingCollection(txPath, tx.transferId(), tx.createdAt(), tx.lastModifiedAt()),
                        request
                ));
                if (depth >= 1) {
                    for (UploadedChunk chunk : store.listChunks(ctx.principal().userId(), tx.transferId())) {
                        entries.add(toEntry(stagingChunkDocument(txPath.resolve(chunk.name()), chunk), request));
                    }
                }
            }
            case CHUNK -> {
                UploadedChunk chunk = store.findChunk(ctx.principal().userId(), parsed.transferId(), parsed.chunkName())
                        .orElseThrow(() -> DavException.notFound("Chunk not found: " + ctx.path()));
                entries.add(toEntry(stagingChunkDocument(ctx.path(), chunk), request));
            }
            case VIRTUAL_FILE -> throw DavException.notFound(
                    "Virtual assembly target '.file' has no properties; run PROPFIND on the parent transfer folder");
        }

        String xml = MultiStatusWriter.writePropfind(entries);
        ctx.sendXml(207, xml);
    }

    private void handleMoveAssemble(DavContext ctx, ParsedStagingPath parsed) throws IOException {
        if (parsed.level() != Level.VIRTUAL_FILE) {
            throw DavException.methodNotAllowed(
                    "MOVE is only supported on the virtual assembly target "
                            + normalizedStagingPrefix() + "/{user}/{transfer-id}/.file");
        }

        DavPath rawDest = ctx.destinationPath();
        DavPath finalPath = resolveFinalDestination(rawDest, ctx.principal());

        if (ctx.repository() instanceof FilteringDavRepository fRepo) {
            rbacEnforcer.enforce(HttpMethod.PUT, ctx.principal(), finalPath, fRepo);
        }

        Set<String> lockTokens = ctx.submittedLockTokens();
        lockManager.assertUnlockedOrTokenValid(finalPath, lockTokens);
        lockManager.assertUnlockedOrTokenValid(finalPath.parent(), lockTokens);

        boolean overwrite = ctx.overwrite();
        boolean knownExisting = !lockTokens.isEmpty()
                && lockManager.activeLocksFor(finalPath).stream().anyMatch(l -> l.path().equals(finalPath));
        if (!overwrite && ctx.repository().find(ctx.principal(), finalPath).isPresent()) {
            throw DavException.preconditionFailed(
                    "Destination already exists and Overwrite is F: " + finalPath, null);
        }

        long expectedLength = parseExpectedTotalLength(ctx);
        String expectedChecksum = parseExpectedChecksum(ctx);
        String contentType = parseUploadContentType(ctx);

        FilteringDavRepository.PutOutcome outcome;
        long totalBytes;
        int chunkCount;
        long verifyMs;
        long repoPutMs;
        long cleanupMs;
        long t0 = System.nanoTime();
        long tAfterPut = t0;
        try (AssembledUpload assembled = store.openForAssembly(
                ctx.principal().userId(),
                parsed.transferId(),
                expectedLength,
                expectedChecksum,
                contentType
        )) {
            long tAfterVerify = System.nanoTime();
            verifyMs = (tAfterVerify - t0) / 1_000_000L;
            totalBytes = assembled.totalBytes();
            chunkCount = assembled.chunkCount();
            if (ctx.repository() instanceof FilteringDavRepository fRepo) {
                outcome = fRepo.putDocumentWithOutcome(
                        ctx.principal(),
                        finalPath,
                        assembled.contentStream(),
                        totalBytes,
                        assembled.contentType(),
                        ctx.submittedLockToken().orElse(null),
                        knownExisting
                );
            } else {
                boolean created = !knownExisting && ctx.repository().find(ctx.principal(), finalPath).isEmpty();
                DavDocument doc = ctx.repository().putDocument(
                        ctx.principal(),
                        finalPath,
                        assembled.contentStream(),
                        totalBytes,
                        assembled.contentType(),
                        ctx.submittedLockToken().orElse(null)
                );
                outcome = new FilteringDavRepository.PutOutcome(doc, created);
            }
            tAfterPut = System.nanoTime();
            repoPutMs = (tAfterPut - tAfterVerify) / 1_000_000L;
            assembled.markCommitted();
        }
        cleanupMs = (System.nanoTime() - tAfterPut) / 1_000_000L;

        if (totalBytes > 0L && !lockTokens.isEmpty()) {
            lockManager.markModified(finalPath, lockTokens);
        }

        DavDocument saved = outcome.document();
        LOG.info("WebDAV chunked upload committed: transfer='{}' user='{}' chunks={} bytes={} dest='{}' created={} verifyMs={} repoPutMs={} cleanupMs={}",
                parsed.transferId(), ctx.principal().userId(), chunkCount, totalBytes,
                saved.path().value(), outcome.created(), verifyMs, repoPutMs, cleanupMs);

        ctx.response()
                .setStatusCode(outcome.created() ? 201 : 204)
                .putHeader("ETag", saved.etag())
                .putHeader("OC-FileId", saved.id())
                .putHeader("X-ECM-Node-Id", saved.id())
                .putHeader("X-ECM-Upload-Chunks", String.valueOf(chunkCount))
                .putHeader("X-ECM-Upload-Bytes", String.valueOf(totalBytes))
                .end();
    }

    private void handleDelete(DavContext ctx, ParsedStagingPath parsed) {
        switch (parsed.level()) {
            case TRANSFER -> {
                boolean deleted = store.deleteTransfer(ctx.principal().userId(), parsed.transferId());
                if (!deleted) {
                    throw DavException.notFound("Chunk upload transfer not found: " + ctx.path());
                }
                ctx.sendStatus(204);
            }
            case CHUNK -> {
                boolean deleted = store.deleteChunk(ctx.principal().userId(), parsed.transferId(), parsed.chunkName());
                if (!deleted) {
                    throw DavException.notFound("Chunk not found: " + ctx.path());
                }
                ctx.sendStatus(204);
            }
            default -> throw DavException.methodNotAllowed(
                    "DELETE is only supported on a transfer folder or individual chunk");
        }
    }

    /**
     * Resolves {@code Destination} for {@code MOVE /.file}, accepting both:
     * <ul>
     *   <li>Direct gateway paths (e.g. {@code /Finance/final.zip})</li>
     *   <li>Nextcloud/ownCloud-style paths ({@code /dav/files/{user}/Finance/final.zip}) where
     *       {@code {user}} must match the authenticated principal</li>
     * </ul>
     */
    DavPath resolveFinalDestination(DavPath rawDest, GatewayPrincipal principal) {
        if (rawDest == null || rawDest.isRoot()) {
            throw DavException.badRequest("Destination must be a target file path");
        }
        String raw = rawDest.value();
        DavPath mapped;
        if (raw.equals(NEXTCLOUD_FILES_PREFIX) || raw.startsWith(NEXTCLOUD_FILES_PREFIX + "/")) {
            String remainder = raw.length() == NEXTCLOUD_FILES_PREFIX.length()
                    ? ""
                    : raw.substring(NEXTCLOUD_FILES_PREFIX.length() + 1);
            int slash = remainder.indexOf('/');
            if (slash <= 0 || slash == remainder.length() - 1) {
                throw DavException.badRequest(
                        "Nextcloud-style Destination must follow /dav/files/{user}/{path/to/file}: " + raw);
            }
            String destUser = remainder.substring(0, slash);
            assertOwnerMatches(destUser, principal);
            mapped = DavPath.of("/" + remainder.substring(slash + 1));
        } else {
            mapped = rawDest;
        }

        if (mapped.isRoot()) {
            throw DavException.badRequest("Destination cannot be the root collection");
        }
        if (isStagingPath(mapped)) {
            throw DavException.forbidden("Destination cannot point inside chunked upload staging area");
        }
        return mapped;
    }

    private ParsedStagingPath parsePath(DavPath path) {
        String prefix = normalizedStagingPrefix();
        String val = path.value();
        if (val.equals(prefix)) {
            return new ParsedStagingPath(Level.ROOT, null, null, null);
        }
        if (!val.startsWith(prefix + "/")) {
            throw DavException.notFound("Not a chunked upload staging path: " + path);
        }
        String remainder = val.substring(prefix.length() + 1);
        String[] parts = remainder.split("/");
        return switch (parts.length) {
            case 1 -> new ParsedStagingPath(Level.USER_ROOT, parts[0], null, null);
            case 2 -> new ParsedStagingPath(Level.TRANSFER, parts[0], parts[1], null);
            case 3 -> VIRTUAL_ASSEMBLY_TARGET.equals(parts[2])
                    ? new ParsedStagingPath(Level.VIRTUAL_FILE, parts[0], parts[1], VIRTUAL_ASSEMBLY_TARGET)
                    : new ParsedStagingPath(Level.CHUNK, parts[0], parts[1], parts[2]);
            default -> throw DavException.notFound("Invalid chunked upload staging path: " + path);
        };
    }

    private static void assertOwnerMatches(String pathUser, GatewayPrincipal principal) {
        if (principal == null || principal.userId() == null || principal.userId().isBlank()) {
            throw DavException.unauthorized("Authentication required");
        }
        if (pathUser == null || !pathUser.equalsIgnoreCase(principal.userId().trim())) {
            throw DavException.forbidden(
                    "Access denied: chunked upload path for user '" + pathUser
                            + "' does not match authenticated user '" + principal.userId() + "'");
        }
    }

    private static long parseExpectedTotalLength(DavContext ctx) {
        Long ocLen = parseOptionalNonNegativeLong(ctx.header("OC-Total-Length"), "OC-Total-Length");
        Long xLen = parseOptionalNonNegativeLong(ctx.header("X-Upload-Total-Size"), "X-Upload-Total-Size");
        if (ocLen != null && xLen != null && !ocLen.equals(xLen)) {
            throw DavException.badRequest(
                    "Conflicting OC-Total-Length (" + ocLen + ") and X-Upload-Total-Size (" + xLen + ") headers");
        }
        return ocLen != null ? ocLen : (xLen != null ? xLen : -1L);
    }

    private static Long parseOptionalNonNegativeLong(String raw, String headerName) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        try {
            long val = Long.parseLong(raw.trim());
            if (val < 0L) {
                throw DavException.badRequest(headerName + " must be >= 0");
            }
            return val;
        } catch (NumberFormatException e) {
            throw DavException.badRequest("Invalid numeric value for " + headerName + ": " + raw);
        }
    }

    private static String parseExpectedChecksum(DavContext ctx) {
        String oc = trimToNull(ctx.header("OC-Checksum"));
        String sha256 = trimToNull(ctx.header("X-Checksum-SHA256"));
        if (sha256 != null && sha256.indexOf(':') < 0) {
            sha256 = "SHA256:" + sha256;
        }
        if (oc != null && sha256 != null && !oc.equalsIgnoreCase(sha256)) {
            throw DavException.badRequest("Conflicting OC-Checksum and X-Checksum-SHA256 headers");
        }
        return oc != null ? oc : sha256;
    }

    private static String parseUploadContentType(DavContext ctx) {
        String explicit = trimToNull(ctx.header("X-Upload-Content-Type"));
        if (explicit != null) {
            return explicit;
        }
        String ct = trimToNull(ctx.header("Content-Type"));
        if (ct == null) {
            return null;
        }
        String lower = ct.toLowerCase(Locale.ROOT);
        if (lower.startsWith("application/xml") || lower.startsWith("text/xml")) {
            return null;
        }
        return ct;
    }

    private PropfindEntry toEntry(DavNode node, PropfindRequest request) {
        return new PropfindEntry(node, propertyResolver.resolve(node, request));
    }

    private static DavCollection stagingCollection(DavPath path, String displayName, Instant createdAt, Instant modifiedAt) {
        String etag = "\"upload-" + modifiedAt.toEpochMilli() + "\"";
        return new DavCollection(path, "upload:" + path.value(), displayName, createdAt, modifiedAt, etag, Map.of());
    }

    private static DavDocument stagingChunkDocument(DavPath path, UploadedChunk chunk) {
        return new DavDocument(
                path,
                "chunk:" + path.value(),
                chunk.name(),
                "application/octet-stream",
                chunk.sizeBytes(),
                chunk.lastModifiedAt(),
                chunk.lastModifiedAt(),
                chunk.etag(),
                "0.0",
                false,
                Map.of()
        );
    }

    private static String trimToNull(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
