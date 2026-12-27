package nl.ecm.gateway.core.state;

import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;

import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavPath;

/**
 * Short-lived, cluster-shared (PostgreSQL or Filesystem) staging record for MS Office / LibreOffice
 * lock files ({@code ~$*}, {@code .~lock.*#}) and Safe-Save atomic-replace temp files ({@code *.tmp},
 * Excel 8-hex temp files) so they never pollute FileNet CPE or break {@code VersionSeries} history.
 */
public record StagedTempFile(
        String path,
        String ownerUser,
        String contentType,
        byte[] content,
        String backupOfPath,
        String etag,
        Instant createdAt,
        Instant updatedAt,
        Instant expiresAt
) {

    public static final long DEFAULT_TTL_SECONDS = 900L; // 15 minutes
    public static final long MAX_STAGED_BYTES = 50L * 1024L * 1024L; // 50 MB cap for temp staging

    public StagedTempFile {
        path = DavPath.of(path == null || path.isBlank() ? "/" : path).value();
        ownerUser = ownerUser == null ? "" : ownerUser.trim();
        contentType = (contentType == null || contentType.isBlank())
                ? "application/octet-stream" : contentType.trim();
        content = content == null ? new byte[0] : content;
        backupOfPath = (backupOfPath == null || backupOfPath.isBlank()) ? null : DavPath.of(backupOfPath).value();
        Instant now = Instant.now();
        createdAt = createdAt == null ? now : createdAt;
        updatedAt = updatedAt == null ? now : updatedAt;
        expiresAt = expiresAt == null ? updatedAt.plusSeconds(DEFAULT_TTL_SECONDS) : expiresAt;
        etag = (etag == null || etag.isBlank())
                ? "\"staged-" + content.length + "-" + updatedAt.toEpochMilli() + "\""
                : etag;
    }

    public boolean isExpired(Instant now) {
        return expiresAt != null && expiresAt.isBefore(now);
    }

    public boolean isVirtualBackup() {
        return backupOfPath != null && !backupOfPath.isBlank();
    }

    public long contentLength() {
        return content.length;
    }

    public DavDocument toDavDocument() {
        DavPath davPath = DavPath.of(path);
        return new DavDocument(
                davPath,
                "staged:" + path,
                davPath.name(),
                contentType,
                content.length,
                createdAt,
                updatedAt,
                etag,
                "0.0",
                false,
                Map.of()
        );
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof StagedTempFile other)) {
            return false;
        }
        return Objects.equals(path, other.path)
                && Objects.equals(ownerUser, other.ownerUser)
                && Objects.equals(contentType, other.contentType)
                && Arrays.equals(content, other.content)
                && Objects.equals(backupOfPath, other.backupOfPath)
                && Objects.equals(etag, other.etag)
                && Objects.equals(createdAt, other.createdAt)
                && Objects.equals(updatedAt, other.updatedAt)
                && Objects.equals(expiresAt, other.expiresAt);
    }

    @Override
    public int hashCode() {
        int result = Objects.hash(path, ownerUser, contentType, backupOfPath, etag, createdAt, updatedAt, expiresAt);
        return 31 * result + Arrays.hashCode(content);
    }

    @Override
    public String toString() {
        return "StagedTempFile[path=" + path
                + ", ownerUser=" + ownerUser
                + ", contentType=" + contentType
                + ", contentLength=" + content.length
                + ", backupOfPath=" + backupOfPath
                + ", etag=" + etag
                + ", expiresAt=" + expiresAt + "]";
    }
}
