package nl.ecm.gateway.core.service;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import nl.ecm.gateway.core.convention.OfficeTempFileClassifier;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.state.AppStateStore;
import nl.ecm.gateway.core.state.StagedTempFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Cohesive collaborator encapsulating MS Office / LibreOffice ephemeral lock &amp; Safe-Save
 * temporary file staging with strict per-user ownership isolation and bounded byte caps.
 */
final class OfficeSafeSaveSupport {

    private static final Logger LOG = LoggerFactory.getLogger(OfficeSafeSaveSupport.class);

    private final AppStateStore tempStagingStore;
    private final ConcurrentHashMap<String, StagedTempFile> fallbackTempStaging;

    OfficeSafeSaveSupport(
            AppStateStore tempStagingStore,
            ConcurrentHashMap<String, StagedTempFile> fallbackTempStaging
    ) {
        this.tempStagingStore = tempStagingStore;
        this.fallbackTempStaging = fallbackTempStaging != null
                ? fallbackTempStaging : new ConcurrentHashMap<>();
    }

    Optional<StagedTempFile> findOwnedStagedTemp(GatewayPrincipal principal, DavPath path) {
        Optional<StagedTempFile> staged = findStagedTemp(path);
        if (staged.isEmpty()) {
            return Optional.empty();
        }
        String owner = staged.get().ownerUser();
        String caller = principal == null ? "" : principal.userId();
        if (owner == null || owner.isBlank() || !owner.equalsIgnoreCase(caller)) {
            return Optional.empty();
        }
        return staged;
    }

    FilteringDavRepository.PutOutcome stageTempPut(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            String contentType,
            boolean knownExisting
    ) {
        Optional<StagedTempFile> existing = findOwnedStagedTemp(principal, documentPath);
        byte[] bytes;
        try {
            bytes = readBoundedBytes(content, StagedTempFile.MAX_STAGED_BYTES);
        } catch (IOException e) {
            throw DavException.internalError("Failed reading Office temp file stream", e);
        }
        Instant now = Instant.now();
        StagedTempFile staged = new StagedTempFile(
                documentPath.value(),
                principal != null ? principal.userId() : "",
                contentType != null && !contentType.isBlank()
                        ? contentType
                        : MimeTypeResolver.resolve(null, documentPath.name()),
                bytes,
                null,
                null,
                existing.map(StagedTempFile::createdAt).orElse(now),
                now,
                now.plusSeconds(StagedTempFile.DEFAULT_TTL_SECONDS)
        );
        saveStagedTemp(staged);
        boolean created = !knownExisting && existing.isEmpty();
        LOG.debug("Staged Office {} file '{}' ({} bytes, created={}, backend untouched)",
                OfficeTempFileClassifier.isOfficeLockFile(documentPath) ? "lock" : "safe-save temp",
                documentPath.value(), bytes.length, created);
        return new FilteringDavRepository.PutOutcome(staged.toDavDocument(), created);
    }

    void recordVirtualBackup(GatewayPrincipal principal, DavPath effectiveSource, DavPath tempDestination) {
        Instant now = Instant.now();
        saveStagedTemp(new StagedTempFile(
                tempDestination.value(),
                principal != null ? principal.userId() : "",
                "application/octet-stream",
                new byte[0],
                effectiveSource.value(),
                null,
                now,
                now,
                now.plusSeconds(StagedTempFile.DEFAULT_TTL_SECONDS)
        ));
        LOG.info("Safe-Save backup intercepted: '{}' -> virtual backup '{}' (ECM document preserved untouched)",
                effectiveSource.value(), tempDestination.value());
    }

    void renameStagedTemp(StagedTempFile staged, DavPath source, DavPath normalizedDest) {
        Instant now = Instant.now();
        saveStagedTemp(new StagedTempFile(
                normalizedDest.value(),
                staged.ownerUser(),
                staged.contentType(),
                staged.content(),
                null,
                null,
                staged.createdAt(),
                now,
                now.plusSeconds(StagedTempFile.DEFAULT_TTL_SECONDS)
        ));
        deleteStagedTemp(source);
    }

    boolean deleteStagedTemp(DavPath path) {
        if (path == null) {
            return false;
        }
        if (tempStagingStore != null) {
            return tempStagingStore.deleteStagedTempFile(path);
        }
        return fallbackTempStaging.remove(path.value()) != null;
    }

    private Optional<StagedTempFile> findStagedTemp(DavPath path) {
        if (path == null) {
            return Optional.empty();
        }
        if (tempStagingStore != null) {
            return tempStagingStore.findStagedTempFile(path);
        }
        StagedTempFile entry = fallbackTempStaging.get(path.value());
        if (entry == null || entry.isExpired(Instant.now())) {
            fallbackTempStaging.remove(path.value());
            return Optional.empty();
        }
        return Optional.of(entry);
    }

    private void saveStagedTemp(StagedTempFile file) {
        if (file == null) {
            return;
        }
        if (tempStagingStore != null) {
            tempStagingStore.saveStagedTempFile(file);
            return;
        }
        if (fallbackTempStaging.size() > 256) {
            Instant now = Instant.now();
            fallbackTempStaging.entrySet().removeIf(e -> e.getValue().isExpired(now));
        }
        fallbackTempStaging.put(file.path(), file);
    }

    private static byte[] readBoundedBytes(InputStream in, long maxBytes) throws IOException {
        if (in == null) {
            return new byte[0];
        }
        int cap = (int) Math.min(maxBytes, Integer.MAX_VALUE - 1);
        byte[] data = in.readNBytes(cap + 1);
        if (data.length > cap) {
            throw new DavException(413, "Staged Office temp file exceeds max size of " + maxBytes + " bytes");
        }
        return data;
    }
}
