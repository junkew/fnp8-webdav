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
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import nl.ecm.gateway.core.domain.DavDocument;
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

/**
 * High-volume, 2-phase archival bulk ingest engine designed for folder trees containing mixed
 * binary files (Office, PDF, ZIP, MSI, etc.) paired with pluggable {@code .mdto} sidecar metadata
 * files (JSON or XML, extensible to E-ARK / PREMIS).
 *
 * <ul>
 *   <li><strong>Pre-flight (dry-run):</strong> scans the entire tree without writing to the ECM,
 *       verifying sidecar syntax, orphan detection, and optional SHA-256 checksums.</li>
 *   <li><strong>Phase 1 (top-down folders):</strong> creates the folder hierarchy sequentially
 *       shallowest-first (preventing FileNet folder race conditions) and applies folder sidecars.</li>
 *   <li><strong>Phase 2 (parallel streaming files):</strong> bounded virtual-thread workers stream
 *       each file once with on-the-fly SHA-256 calculation, skip already-ingested items idempotently
 *       via {@link IngestLedger}, quarantine checksum mismatches, and persist canonical MDTO metadata.</li>
 * </ul>
 */
public class BulkIngestEngine {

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

        // Validate root and subfolder sidecars if present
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
                    String actualSha = computeSha256(file);
                    if (!actualSha.equalsIgnoreCase(meta.checksumValue())) {
                        checksumMismatches++;
                        issues.add(new PreFlightIssue("ERROR", relPath, "CHECKSUM_MISMATCH",
                                "Verwacht SHA-256=" + meta.checksumValue() + ", maar werkelijk=" + actualSha));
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
     * Executes the 2-phase archival bulk ingest into any {@link DavRepository} adapter
     * ({@code LocalFileSystemDavRepository}, {@code FileNetDavRepository}, {@code InMemoryDavRepository}, etc.).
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

        List<Path> folders = new ArrayList<>();
        List<Path> contentFiles = new ArrayList<>();
        List<Path> sidecarFiles = new ArrayList<>();
        scanTree(normalizedRoot, folders, contentFiles, sidecarFiles);

        // Phase 1: Create all folders top-down (shallowest first) to avoid parent creation races
        int foldersCreated = 0;
        if (ensureFolderExists(targetRepo, principal, targetRoot)) {
            foldersCreated++;
        }
        Optional<Path> rootSidecar = findFolderSidecar(normalizedRoot);
        if (rootSidecar.isPresent()) {
            try {
                CanonicalIngestMetadata meta = parserRegistry.parse(rootSidecar.get());
                applyMetadata(targetRepo, principal, targetRoot, meta, options.preserveRawSidecarProperty());
            } catch (Exception ignore) {
            }
        }
        folders.sort(Comparator.comparingInt(p -> normalizedRoot.relativize(p).getNameCount()));
        for (Path folder : folders) {
            DavPath davFolder = toTargetDavPath(normalizedRoot, folder, targetRoot);
            if (ensureFolderExists(targetRepo, principal, davFolder)) {
                foldersCreated++;
            }
            Optional<Path> folderSidecar = findFolderSidecar(folder);
            if (folderSidecar.isPresent()) {
                try {
                    CanonicalIngestMetadata meta = parserRegistry.parse(folderSidecar.get());
                    applyMetadata(targetRepo, principal, davFolder, meta, options.preserveRawSidecarProperty());
                } catch (Exception ignore) {
                }
            }
        }

        // Phase 2: Stream documents in parallel with bounded virtual threads
        AtomicInteger ingested = new AtomicInteger();
        AtomicInteger skipped = new AtomicInteger();
        AtomicInteger quarantined = new AtomicInteger();
        AtomicInteger failed = new AtomicInteger();
        AtomicLong totalBytes = new AtomicLong();
        List<IngestLedgerEntry> runEntries = new CopyOnWriteArrayList<>();

        int concurrency = Math.max(1, options.maxConcurrency());
        Semaphore permits = new Semaphore(concurrency);
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<?>> futures = new ArrayList<>();
            for (Path file : contentFiles) {
                futures.add(executor.submit(() -> {
                    try {
                        permits.acquire();
                        try {
                            IngestLedgerEntry entry = ingestSingleFile(
                                    normalizedRoot, file, targetRoot, targetRepo, principal, ledger, options
                            );
                            runEntries.add(entry);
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
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        failed.incrementAndGet();
                    }
                }));
            }
            for (Future<?> f : futures) {
                try {
                    f.get();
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
        String actualSha = "";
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

            // Compute SHA-256 to verify idempotency and sidecar checksum before writing to ECM
            actualSha = computeSha256(file);
            if (ledger.isAlreadyIngested(relPath, actualSha)) {
                return new IngestLedgerEntry(
                        relPath, targetDavPath.value(), sourceId, actualSha, size,
                        IngestStatus.SKIPPED_ALREADY_INGESTED,
                        ledger.find(relPath).map(IngestLedgerEntry::ecmObjectId).orElse(""),
                        "", Instant.now()
                );
            }

            if (options.verifyChecksums() && metadata != null
                    && metadata.checksumValue() != null && !metadata.checksumValue().isBlank()
                    && !actualSha.equalsIgnoreCase(metadata.checksumValue())) {
                IngestLedgerEntry q = new IngestLedgerEntry(
                        relPath, targetDavPath.value(), sourceId, actualSha, size,
                        IngestStatus.QUARANTINED, "",
                        "SHA-256 mismatch: sidecar=" + metadata.checksumValue() + ", bestand=" + actualSha,
                        Instant.now()
                );
                ledger.record(q);
                return q;
            }

            String mime = MimeTypeResolver.resolve(null, file.getFileName().toString());
            DavDocument saved;
            try (InputStream rawIn = Files.newInputStream(file)) {
                saved = targetRepo.putDocument(principal, targetDavPath, rawIn, size, mime, null);
            }

            if (metadata != null) {
                applyMetadata(targetRepo, principal, targetDavPath, metadata, options.preserveRawSidecarProperty());
            } else {
                targetRepo.updateProperties(principal, targetDavPath, List.of(
                        DavPropertyUpdate.set(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "IngestSha256"), actualSha)
                ));
            }

            IngestLedgerEntry done = new IngestLedgerEntry(
                    relPath, targetDavPath.value(), sourceId, actualSha, size,
                    IngestStatus.INGESTED, saved.id(), "", Instant.now()
            );
            ledger.record(done);
            return done;
        } catch (Exception e) {
            IngestLedgerEntry err = new IngestLedgerEntry(
                    relPath, targetDavPath.value(), sourceId, actualSha, size,
                    IngestStatus.FAILED, "", e.getMessage(), Instant.now()
            );
            ledger.record(err);
            return err;
        }
    }

    private static void applyMetadata(
            DavRepository repo,
            GatewayPrincipal principal,
            DavPath path,
            CanonicalIngestMetadata meta,
            boolean preserveRawSidecarProperty
    ) {
        Map<DavPropertyName, String> props = new LinkedHashMap<>(meta.toDavProperties());
        if (preserveRawSidecarProperty && meta.rawSidecarBytes().length > 0) {
            props.put(new DavPropertyName(CanonicalIngestMetadata.MDTO_NAMESPACE, "RawSidecar"), meta.rawSidecarAsString());
        }
        if (props.isEmpty()) {
            return;
        }
        List<DavPropertyUpdate> updates = new ArrayList<>();
        for (Map.Entry<DavPropertyName, String> e : props.entrySet()) {
            updates.add(DavPropertyUpdate.set(e.getKey(), e.getValue()));
        }
        repo.updateProperties(principal, path, updates);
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

    public static String computeSha256(Path file) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[64 * 1024];
            try (DigestInputStream dis = new DigestInputStream(Files.newInputStream(file), md)) {
                while (dis.read(buf) != -1) {
                    // stream through digest
                }
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
