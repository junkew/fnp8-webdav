package nl.ecm.gateway.ingest.engine;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.service.MimeTypeResolver;
import nl.ecm.gateway.ingest.domain.CanonicalIngestMetadata;
import nl.ecm.gateway.ingest.domain.IngestLedgerEntry;
import nl.ecm.gateway.ingest.domain.IngestReport;
import nl.ecm.gateway.ingest.domain.IngestStatus;
import nl.ecm.gateway.ingest.domain.PreFlightReport;
import nl.ecm.gateway.ingest.domain.PreFlightReport.PreFlightIssue;
import nl.ecm.gateway.ingest.port.IngestLedger;
import nl.ecm.gateway.ingest.sidecar.SidecarParserRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * High-volume, TB-ready 2-phase archival bulk ingest engine designed for large folder trees
 * paired with pluggable {@code .mdto} sidecar metadata files (JSON or XML).
 *
 * <ul>
 *   <li><strong>Pre-flight (dry-run):</strong> scans the tree without writing to the ECM, verifying
 *       sidecar syntax, orphan detection, and sidecar-specified checksums (SHA-256, SHA-512, etc.).</li>
 *   <li><strong>Phase 1 (top-down folders):</strong> creates the folder hierarchy shallowest-first
 *       with verified metadata writes and retry on transient failures.</li>
 *   <li><strong>Phase 2 (bounded streaming files):</strong> acquires concurrency permits before
 *       dispatching virtual threads (bounded heap queue), performs single-pass SHA-256 + upload
 *       where possible, verifies {@code updateProperties} status codes, retries transient I/O/5xx
 *       errors with exponential backoff, and avoids {@code CopyOnWriteArrayList} O(N²) overhead.</li>
 * </ul>
 */
public class BulkIngestEngine {

    private static final Logger LOG = LoggerFactory.getLogger(BulkIngestEngine.class);
    private static final int MAX_REPORT_ENTRIES = 10_000;
    private static final int MAX_RETRY_ATTEMPTS = 3;

    public record IngestOptions(
            int maxConcurrency,
            boolean verifyChecksums,
            boolean requireSidecar,
            boolean preserveRawSidecarProperty
    ) {
        public static IngestOptions defaults() {
            return new IngestOptions(4, true, false, true);
        }
    }

    private final SidecarParserRegistry parserRegistry;

    public BulkIngestEngine() {
        this(SidecarParserRegistry.defaultRegistry());
    }

    public BulkIngestEngine(SidecarParserRegistry parserRegistry) {
        this.parserRegistry = parserRegistry;
    }

    /**
     * Offline pre-flight validation scan (zero writes to the target ECM repository).
     */
    public PreFlightReport preFlight(Path sourceRoot, boolean verifyChecksums) throws IOException {
        Path normalizedRoot = sourceRoot.toAbsolutePath().normalize();
        if (!Files.isDirectory(normalizedRoot)) {
            throw new IllegalArgumentException("Bronmap bestaat niet: " + normalizedRoot);
        }

        List<Path> folders = new ArrayList<>();
        List<Path> contentFiles = new ArrayList<>();
        List<Path> sidecarFiles = new ArrayList<>();
        scanTree(normalizedRoot, folders, contentFiles, sidecarFiles);

        Set<Path> matchedSidecars = new HashSet<>();
        List<PreFlightIssue> issues = new ArrayList<>();
        int matchedCount = 0;
        int missingCount = 0;
        int invalidCount = 0;
        int checksumMismatches = 0;
        long totalBytes = 0L;

        List<Path> allFoldersToCheck = new ArrayList<>();
        allFoldersToCheck.add(normalizedRoot);
        allFoldersToCheck.addAll(folders);
        for (Path folder : allFoldersToCheck) {
            Optional<Path> folderSidecar = findFolderSidecar(folder);
            if (folderSidecar.isPresent()) {
                Path sc = folderSidecar.get();
                matchedSidecars.add(sc);
                try {
                    parserRegistry.parse(sc);
                } catch (Exception e) {
                    invalidCount++;
                    issues.add(new PreFlightIssue("ERROR", rel(normalizedRoot, sc), "INVALID_SIDECAR", e.getMessage()));
                }
            }
        }

        for (Path file : contentFiles) {
            long size = Files.size(file);
            totalBytes += size;
            String relPath = rel(normalizedRoot, file);
            Optional<Path> sidecar = findFileSidecar(file);
            if (sidecar.isEmpty()) {
                missingCount++;
                issues.add(new PreFlightIssue("WARN", relPath, "MISSING_SIDECAR",
                        "Geen .mdto sidecar gevonden naast bestand; wordt zonder MDTO-metadata geïmporteerd."));
                continue;
            }
            Path sc = sidecar.get();
            matchedSidecars.add(sc);
            matchedCount++;
            try {
                CanonicalIngestMetadata meta = parserRegistry.parse(sc);
                if (verifyChecksums && meta.checksumValue() != null && !meta.checksumValue().isBlank()) {
                    String alg = normalizeDigestAlgorithm(meta.checksumAlgorithm());
                    String actualDigest = computeDigest(file, alg);
                    if (!actualDigest.equalsIgnoreCase(meta.checksumValue().trim())) {
                        checksumMismatches++;
                        issues.add(new PreFlightIssue("ERROR", relPath, "CHECKSUM_MISMATCH",
                                "Verwacht " + alg + "=" + meta.checksumValue() + ", maar werkelijk=" + actualDigest));
                    }
                }
            } catch (Exception e) {
                invalidCount++;
                issues.add(new PreFlightIssue("ERROR", rel(normalizedRoot, sc), "INVALID_SIDECAR", e.getMessage()));
            }
        }

        int orphanCount = 0;
        for (Path sc : sidecarFiles) {
            if (!matchedSidecars.contains(sc)) {
                orphanCount++;
                issues.add(new PreFlightIssue("WARN", rel(normalizedRoot, sc), "ORPHAN_SIDECAR",
                        "Wees-sidecar zonder bijbehorend binair bestand."));
            }
        }

        return new PreFlightReport(
                folders.size(),
                contentFiles.size(),
                matchedCount,
                missingCount,
                orphanCount,
                invalidCount,
                checksumMismatches,
                totalBytes,
                List.copyOf(issues)
        );
    }

    /**
     * Executes the 2-phase archival bulk ingest into any {@link DavRepository} adapter.
     */
    public IngestReport ingest(
            Path sourceRoot,
            DavPath targetRoot,
            DavRepository targetRepo,
            GatewayPrincipal principal,
            IngestLedger ledger,
            IngestOptions options
    ) throws IOException {
        long startNanos = System.nanoTime();
        Path normalizedRoot = sourceRoot.toAbsolutePath().normalize();
        if (!Files.isDirectory(normalizedRoot)) {
            throw new IllegalArgumentException("Bronmap bestaat niet: " + normalizedRoot);
        }

        // Phase 1: Discover and create all folders top-down (shallowest first)
        List<Path> folders = new ArrayList<>();
        try (Stream<Path> dirWalk = Files.walk(normalizedRoot)) {
            dirWalk.filter(p -> !p.equals(normalizedRoot) && Files.isDirectory(p))
                    .forEach(folders::add);
        }
        folders.sort(Comparator.comparingInt((Path p) -> normalizedRoot.relativize(p).getNameCount())
                .thenComparing(Path::toString));

        int foldersCreated = 0;
        if (ensureFolderExists(targetRepo, principal, targetRoot)) {
            foldersCreated++;
        }
        applyFolderSidecarIfPresent(normalizedRoot, targetRoot, targetRepo, principal, options);
        for (Path folder : folders) {
            DavPath davFolder = toTargetDavPath(normalizedRoot, folder, targetRoot);
            if (ensureFolderExists(targetRepo, principal, davFolder)) {
                foldersCreated++;
            }
            applyFolderSidecarIfPresent(folder, davFolder, targetRepo, principal, options);
        }

        // Phase 2: Stream content files lazily with backpressure-gated virtual threads (O(1) queue memory)
        AtomicInteger ingested = new AtomicInteger();
        AtomicInteger skipped = new AtomicInteger();
        AtomicInteger quarantined = new AtomicInteger();
        AtomicInteger failed = new AtomicInteger();
        AtomicLong totalBytes = new AtomicLong();
        AtomicInteger reportEntryCount = new AtomicInteger();
        ConcurrentLinkedQueue<IngestLedgerEntry> runEntries = new ConcurrentLinkedQueue<>();

        int concurrency = Math.max(1, options.maxConcurrency());
        Semaphore permits = new Semaphore(concurrency);
        List<Future<?>> inFlight = new ArrayList<>();

        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor();
             Stream<Path> fileWalk = Files.walk(normalizedRoot)) {
            var it = fileWalk
                    .filter(p -> Files.isRegularFile(p) && !SidecarParserRegistry.isSidecarFile(p))
                    .iterator();
            while (it.hasNext()) {
                Path file = it.next();
                try {
                    // Acquire permit BEFORE submitting so 1M files do not allocate 1M pending tasks in heap
                    permits.acquire();
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    failed.incrementAndGet();
                    break;
                }
                Future<?> future = executor.submit(() -> {
                    try {
                        IngestLedgerEntry entry = ingestSingleFile(
                                normalizedRoot, file, targetRoot, targetRepo, principal, ledger, options
                        );
                        if (reportEntryCount.incrementAndGet() <= MAX_REPORT_ENTRIES) {
                            runEntries.add(entry);
                        }
                        switch (entry.status()) {
                            case INGESTED -> {
                                ingested.incrementAndGet();
                                totalBytes.addAndGet(entry.byteSize());
                            }
                            case SKIPPED_ALREADY_INGESTED -> skipped.incrementAndGet();
                            case QUARANTINED -> quarantined.incrementAndGet();
                            default -> failed.incrementAndGet();
                        }
                    } finally {
                        permits.release();
                    }
                });
                inFlight.add(future);
                // Periodically prune completed futures to keep list bounded on massive trees
                if (inFlight.size() >= concurrency * 4) {
                    drainCompletedFutures(inFlight, failed);
                }
            }
            for (Future<?> f : inFlight) {
                try {
                    f.get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    failed.incrementAndGet();
                } catch (Exception e) {
                    failed.incrementAndGet();
                }
            }
        }

        long durationMs = (System.nanoTime() - startNanos) / 1_000_000L;
        return new IngestReport(
                foldersCreated,
                ingested.get(),
                skipped.get(),
                quarantined.get(),
                failed.get(),
                totalBytes.get(),
                durationMs,
                List.copyOf(runEntries)
        );
    }

    private void applyFolderSidecarIfPresent(
            Path folder,
            DavPath davFolder,
            DavRepository targetRepo,
            GatewayPrincipal principal,
            IngestOptions options
    ) {
        Optional<Path> sidecar = findFolderSidecar(folder);
        if (sidecar.isEmpty()) {
            return;
        }
        try {
            CanonicalIngestMetadata meta = parserRegistry.parse(sidecar.get());
            applyMetadataWithRetry(targetRepo, principal, davFolder, meta, options.preserveRawSidecarProperty());
        } catch (Exception e) {
            LOG.warn("Failed applying folder sidecar for {}: {}", davFolder, e.getMessage());
        }
    }

    private IngestLedgerEntry ingestSingleFile(
            Path sourceRoot,
            Path file,
            DavPath targetRoot,
            DavRepository targetRepo,
            GatewayPrincipal principal,
            IngestLedger ledger,
            IngestOptions options
    ) {
        String relPath = rel(sourceRoot, file);
        DavPath targetDavPath = toTargetDavPath(sourceRoot, file, targetRoot);
        long size = 0L;
        String actualSha256 = "";
        String sourceId = "";

        try {
            size = Files.size(file);
            Optional<Path> sidecarPath = findFileSidecar(file);
            CanonicalIngestMetadata metadata = null;

            if (sidecarPath.isPresent()) {
                try {
                    metadata = parserRegistry.parse(sidecarPath.get());
                    sourceId = metadata.sourceId();
                } catch (Exception parseErr) {
                    IngestLedgerEntry q = new IngestLedgerEntry(
                            relPath, targetDavPath.value(), "", "", size,
                            IngestStatus.QUARANTINED, "", "Ongeldige sidecar: " + parseErr.getMessage(), Instant.now()
                    );
                    ledger.record(q);
                    return q;
                }
            } else if (options.requireSidecar()) {
                IngestLedgerEntry q = new IngestLedgerEntry(
                        relPath, targetDavPath.value(), "", "", size,
                        IngestStatus.QUARANTINED, "", "Verplichte .mdto sidecar ontbreekt", Instant.now()
                );
                ledger.record(q);
                return q;
            }

            boolean hasPriorLedgerEntry = ledger.find(relPath).isPresent();
            boolean hasSidecarChecksum = options.verifyChecksums()
                    && metadata != null
                    && metadata.checksumValue() != null
                    && !metadata.checksumValue().isBlank();

            String mime = MimeTypeResolver.resolve(null, file.getFileName().toString());
            DavDocument saved;

            if (!hasPriorLedgerEntry && !hasSidecarChecksum) {
                // Fast single-pass streaming upload: calculate SHA-256 on the fly during putDocument!
                UploadWithDigest uploaded = uploadSinglePassWithRetry(targetRepo, principal, targetDavPath, file, size, mime);
                saved = uploaded.document();
                actualSha256 = uploaded.sha256();
            } else {
                String expectedAlg = hasSidecarChecksum
                        ? normalizeDigestAlgorithm(metadata.checksumAlgorithm())
                        : "SHA-256";
                DigestPair digests = computeSha256AndTargetDigest(file, expectedAlg);
                actualSha256 = digests.sha256();

                if (ledger.isAlreadyIngested(relPath, actualSha256)) {
                    return new IngestLedgerEntry(
                            relPath, targetDavPath.value(), sourceId, actualSha256, size,
                            IngestStatus.SKIPPED_ALREADY_INGESTED,
                            ledger.find(relPath).map(IngestLedgerEntry::ecmObjectId).orElse(""),
                            "", Instant.now()
                    );
                }
                if (hasSidecarChecksum && !digests.targetDigest().equalsIgnoreCase(metadata.checksumValue().trim())) {
                    IngestLedgerEntry q = new IngestLedgerEntry(
                            relPath, targetDavPath.value(), sourceId, actualSha256, size,
                            IngestStatus.QUARANTINED, "",
                            expectedAlg + " mismatch: sidecar=" + metadata.checksumValue() + ", bestand=" + digests.targetDigest(),
                            Instant.now()
                    );
                    ledger.record(q);
                    return q;
                }
                saved = uploadWithRetry(targetRepo, principal, targetDavPath, file, size, mime);
            }

            if (metadata != null) {
                applyMetadataWithRetry(targetRepo, principal, targetDavPath, metadata, options.preserveRawSidecarProperty());
            } else {
                updatePropertiesStrictWithRetry(targetRepo, principal, targetDavPath, List.of(
                        DavPropertyUpdate.set(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "IngestSha256"), actualSha256)
                ));
            }

            IngestLedgerEntry done = new IngestLedgerEntry(
                    relPath, targetDavPath.value(), sourceId, actualSha256, size,
                    IngestStatus.INGESTED, saved.id(), "", Instant.now()
            );
            ledger.record(done);
            return done;
        } catch (Exception e) {
            IngestLedgerEntry err = new IngestLedgerEntry(
                    relPath, targetDavPath.value(), sourceId, actualSha256, size,
                    IngestStatus.FAILED, "", e.getMessage(), Instant.now()
            );
            ledger.record(err);
            return err;
        }
    }

    private record UploadWithDigest(DavDocument document, String sha256) {
    }

    private record DigestPair(String sha256, String targetDigest) {
    }

    private static UploadWithDigest uploadSinglePassWithRetry(
            DavRepository repo,
            GatewayPrincipal principal,
            DavPath targetPath,
            Path file,
            long size,
            String mime
    ) throws Exception {
        return withRetry(() -> {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            try (InputStream rawIn = Files.newInputStream(file);
                 DigestInputStream dis = new DigestInputStream(rawIn, md)) {
                DavDocument doc = repo.putDocument(principal, targetPath, dis, size, mime, null);
                return new UploadWithDigest(doc, HexFormat.of().formatHex(md.digest()));
            }
        });
    }

    private static DavDocument uploadWithRetry(
            DavRepository repo,
            GatewayPrincipal principal,
            DavPath targetPath,
            Path file,
            long size,
            String mime
    ) throws Exception {
        return withRetry(() -> {
            try (InputStream rawIn = Files.newInputStream(file)) {
                return repo.putDocument(principal, targetPath, rawIn, size, mime, null);
            }
        });
    }

    private static void applyMetadataWithRetry(
            DavRepository repo,
            GatewayPrincipal principal,
            DavPath path,
            CanonicalIngestMetadata meta,
            boolean preserveRawSidecarProperty
    ) throws Exception {
        Map<DavPropertyName, String> props = new LinkedHashMap<>(meta.toDavProperties());
        if (preserveRawSidecarProperty && meta.rawSidecarBytes().length > 0) {
            props.put(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "RawSidecar"), meta.rawSidecarAsString());
        }
        if (props.isEmpty()) {
            return;
        }
        List<DavPropertyUpdate> updates = new ArrayList<>(props.size());
        for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
            updates.add(DavPropertyUpdate.set(e.getKey(), e.getValue()));
        }
        updatePropertiesStrictWithRetry(repo, principal, path, updates);
    }

    private static void updatePropertiesStrictWithRetry(
            DavRepository repo,
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    ) throws Exception {
        withRetry(() -> {
            Map<DavPropertyName, Integer> results = repo.updateProperties(principal, path, updates);
            if (results != null) {
                List<String> failedProps = new ArrayList<>();
                for (Map.Entry<DavPropertyName, Integer> entry : results.entrySet()) {
                    Integer status = entry.getValue();
                    if (status != null && status >= 400) {
                        failedProps.add(entry.getKey().localName() + "=" + status);
                    }
                }
                if (!failedProps.isEmpty()) {
                    throw new IOException("Metadata update failed on " + path + ": " + String.join(", ", failedProps));
                }
            }
            return null;
        });
    }

    @FunctionalInterface
    private interface RetryableAction<T> {
        T run() throws Exception;
    }

    private static <T> T withRetry(RetryableAction<T> action) throws Exception {
        Exception last = null;
        long backoffMs = 200L;
        for (int attempt = 1; attempt <= MAX_RETRY_ATTEMPTS; attempt++) {
            try {
                return action.run();
            } catch (Exception e) {
                last = e;
                if (!isRetryable(e) || attempt >= MAX_RETRY_ATTEMPTS) {
                    throw e;
                }
                try {
                    Thread.sleep(backoffMs);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw e;
                }
                backoffMs *= 3L;
            }
        }
        throw last;
    }

    private static boolean isRetryable(Exception e) {
        if (e instanceof DavException de) {
            int code = de.statusCode();
            return code == 429 || code == 500 || code == 502 || code == 503 || code == 504;
        }
        return e instanceof IOException;
    }

    private static void drainCompletedFutures(List<Future<?>> futures, AtomicInteger failed) {
        var it = futures.iterator();
        while (it.hasNext()) {
            Future<?> f = it.next();
            if (f.isDone()) {
                it.remove();
                try {
                    f.get();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    failed.incrementAndGet();
                } catch (Exception e) {
                    failed.incrementAndGet();
                }
            }
        }
    }

    private static boolean ensureFolderExists(DavRepository repo, GatewayPrincipal principal, DavPath folderPath) {
        if (folderPath.isRoot()) {
            return false;
        }
        if (repo.find(principal, folderPath).isPresent()) {
            return false;
        }
        ensureFolderExists(repo, principal, folderPath.parent());
        if (repo.find(principal, folderPath).isEmpty()) {
            repo.createCollection(principal, folderPath);
            return true;
        }
        return false;
    }

    private static void scanTree(Path root, List<Path> folders, List<Path> contentFiles, List<Path> sidecarFiles)
            throws IOException {
        try (Stream<Path> walk = Files.walk(root)) {
            for (Path p : walk.sorted().toList()) {
                if (p.equals(root)) {
                    continue;
                }
                if (Files.isDirectory(p)) {
                    folders.add(p);
                } else if (Files.isRegularFile(p)) {
                    if (SidecarParserRegistry.isSidecarFile(p)) {
                        sidecarFiles.add(p);
                    } else {
                        contentFiles.add(p);
                    }
                }
            }
        }
    }

    private static Optional<Path> findFileSidecar(Path contentFile) {
        Path parent = contentFile.getParent();
        String fileName = contentFile.getFileName().toString();
        List<String> candidates = new ArrayList<>();
        candidates.add(fileName + ".mdto");
        candidates.add(fileName + ".MDTO");
        candidates.add(fileName + ".mtdo");
        candidates.add(fileName + ".MTDO");
        candidates.add(fileName + ".mdto.json");
        candidates.add(fileName + ".mdto.xml");
        int dot = fileName.lastIndexOf('.');
        if (dot > 0) {
            String base = fileName.substring(0, dot);
            candidates.add(base + ".mdto");
            candidates.add(base + ".MDTO");
        }
        for (String name : candidates) {
            Path candidate = parent.resolve(name);
            if (Files.isRegularFile(candidate)) {
                return Optional.of(candidate);
            }
        }
        return Optional.empty();
    }

    private static Optional<Path> findFolderSidecar(Path folder) {
        for (String name : List.of("folder.mdto", "folder.MDTO", "_folder.mdto")) {
            Path candidate = folder.resolve(name);
            if (Files.isRegularFile(candidate)) {
                return Optional.of(candidate);
            }
        }
        return Optional.empty();
    }

    private static DavPath toTargetDavPath(Path sourceRoot, Path entry, DavPath targetRoot) {
        String rel = rel(sourceRoot, entry);
        return targetRoot.isRoot() ? DavPath.of("/" + rel) : DavPath.of(targetRoot.value() + "/" + rel);
    }

    private static String rel(Path root, Path entry) {
        return root.relativize(entry).toString().replace('\\', '/');
    }

    static String normalizeDigestAlgorithm(String rawAlgorithm) {
        if (rawAlgorithm == null || rawAlgorithm.isBlank()) {
            return "SHA-256";
        }
        String norm = rawAlgorithm.trim().toUpperCase(Locale.ROOT).replace("_", "-");
        return switch (norm) {
            case "SHA256", "SHA-256" -> "SHA-256";
            case "SHA512", "SHA-512" -> "SHA-512";
            case "SHA384", "SHA-384" -> "SHA-384";
            case "SHA1", "SHA-1" -> "SHA-1";
            case "MD5" -> "MD5";
            default -> norm;
        };
    }

    public static String computeSha256(Path file) throws IOException {
        return computeDigest(file, "SHA-256");
    }

    public static String computeDigest(Path file, String algorithm) throws IOException {
        String jcaName = normalizeDigestAlgorithm(algorithm);
        try {
            MessageDigest md = MessageDigest.getInstance(jcaName);
            byte[] buf = new byte[64 * 1024];
            try (DigestInputStream dis = new DigestInputStream(Files.newInputStream(file), md)) {
                while (dis.read(buf) != -1) {
                    // stream through digest
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("Niet-ondersteund checksum-algoritme: " + algorithm, e);
        }
    }

    private static DigestPair computeSha256AndTargetDigest(Path file, String targetAlg) throws IOException {
        String normTarget = normalizeDigestAlgorithm(targetAlg);
        if ("SHA-256".equals(normTarget)) {
            String sha = computeDigest(file, "SHA-256");
            return new DigestPair(sha, sha);
        }
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            MessageDigest target = MessageDigest.getInstance(normTarget);
            byte[] buf = new byte[64 * 1024];
            try (InputStream in = Files.newInputStream(file)) {
                int read;
                while ((read = in.read(buf)) != -1) {
                    sha256.update(buf, 0, read);
                    target.update(buf, 0, read);
                }
            }
            return new DigestPair(
                    HexFormat.of().formatHex(sha256.digest()),
                    HexFormat.of().formatHex(target.digest())
            );
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalArgumentException("Niet-ondersteund checksum-algoritme: " + targetAlg, e);
        }
    }
}
