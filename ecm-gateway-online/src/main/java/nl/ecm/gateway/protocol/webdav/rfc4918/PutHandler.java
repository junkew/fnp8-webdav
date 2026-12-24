package nl.ecm.gateway.protocol.webdav.rfc4918;

import java.io.InputStream;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.vertx.core.http.HttpMethod;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.convention.OfficeTempFileClassifier;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavLock;
import nl.ecm.gateway.core.port.LockManager;
import nl.ecm.gateway.core.service.FilteringDavRepository;
import nl.ecm.gateway.protocol.webdav.DavContext;
import nl.ecm.gateway.protocol.webdav.MsDavExtEnvelopeUnwrapper;
import nl.ecm.gateway.protocol.webdav.WebDavMethodHandler;
import nl.ecm.gateway.protocol.webdav.WebDavRouterRegistrar;

/**
 * RFC 4918 §9.7 {@code PUT} with streamed upload body, lock enforcement, MS-WDVME
 * {@code X-MSDAVEXTLockTimeout}, and {@code multipart/MSDAVEXTPrefixEncoded} envelope unwrapping.
 */
@ApplicationScoped
public class PutHandler implements WebDavMethodHandler {

    private static final Pattern SECOND_PATTERN = Pattern.compile("Second-(\\d+)", Pattern.CASE_INSENSITIVE);

    @Inject
    LockManager lockManager;

    @Override
    public HttpMethod method() {
        return HttpMethod.PUT;
    }

    @Override
    public boolean isWriteOperation() {
        return true;
    }

    @Override
    public boolean streamsRequestBody() {
        return true;
    }

    @Override
    public void handle(DavContext ctx) throws Exception {
        Set<String> lockTokens = ctx.submittedLockTokens();
        lockManager.assertUnlockedOrTokenValid(ctx.path(), lockTokens);
        lockManager.assertUnlockedOrTokenValid(ctx.path().parent(), lockTokens);

        // Only treat target as knownExisting when an active lock is placed directly on ctx.path() itself,
        // NOT merely inherited from an ancestor folder's Depth: infinity lock (otherwise new files skip create policies!)
        boolean knownExisting = !lockTokens.isEmpty()
                && lockManager.activeLocksFor(ctx.path()).stream().anyMatch(l -> l.path().equals(ctx.path()));
        String contentType = ctx.header("Content-Type");
        long length = ctx.requestBodyLength();

        FilteringDavRepository.PutOutcome outcome;
        long effectiveLength = length;
        try (InputStream rawBody = ctx.openRequestBodyStream()) {
            InputStream effectiveBody = rawBody;
            String effectiveContentType = contentType;
            if (MsDavExtEnvelopeUnwrapper.isEncoded(contentType)) {
                MsDavExtEnvelopeUnwrapper.UnwrappedPayload unwrapped = MsDavExtEnvelopeUnwrapper.unwrap(rawBody, length);
                effectiveBody = unwrapped.stream();
                effectiveLength = unwrapped.contentLength();
                effectiveContentType = null;
            }
            if (ctx.repository() instanceof FilteringDavRepository fRepo) {
                outcome = fRepo.putDocumentWithOutcome(
                        ctx.principal(),
                        ctx.path(),
                        effectiveBody,
                        effectiveLength,
                        effectiveContentType,
                        ctx.submittedLockToken().orElse(null),
                        knownExisting
                );
            } else {
                boolean created = !knownExisting && ctx.repository().find(ctx.principal(), ctx.path()).isEmpty();
                DavDocument doc = ctx.repository().putDocument(
                        ctx.principal(),
                        ctx.path(),
                        effectiveBody,
                        effectiveLength,
                        effectiveContentType,
                        ctx.submittedLockToken().orElse(null)
                );
                outcome = new FilteringDavRepository.PutOutcome(doc, created);
            }
        }

        DavDocument saved = outcome.document();
        if ((effectiveLength == 0 && outcome.created())
                || OfficeTempFileClassifier.isOfficeTempOrLockFile(ctx.path())) {
            // Skip redundant OpenSearch indexing for 0-byte placeholders and staged Office temp/lock files
            ctx.putAttribute(WebDavRouterRegistrar.CTX_SKIP_OPENSEARCH_INDEX, Boolean.TRUE);
        }

        if (effectiveLength > 0 && !lockTokens.isEmpty()) {
            lockManager.markModified(ctx.path(), lockTokens);
        }

        int status = outcome.created() ? 201 : 204;
        var res = ctx.response()
                .setStatusCode(status)
                .putHeader("ETag", saved.etag());

        String msLockTimeout = ctx.header("X-MSDAVEXTLockTimeout");
        if (ctx.config().webdav().msWdvmeEnabled()
                && msLockTimeout != null
                && !msLockTimeout.isBlank()
                && lockManager.activeLocksFor(ctx.path()).isEmpty()) {
            long timeoutSeconds = parseTimeoutSeconds(msLockTimeout);
            DavLock lock = lockManager.acquire(
                    ctx.path(),
                    "exclusive",
                    "0",
                    ctx.principal().userId(),
                    timeoutSeconds,
                    ctx.principal().userId()
            );
            if (ctx.repository().versioningPolicy() == VersioningPolicy.LOCK_BASED && !saved.checkedOut()) {
                ctx.versionRepository().ifPresent(vr -> vr.checkout(ctx.principal(), ctx.path()));
            }
            res.putHeader("Lock-Token", "<" + lock.token() + ">");
            res.putHeader("X-MSDAVEXTLockTimeout", "Second-" + timeoutSeconds);
        }

        res.end();
    }

    private static long parseTimeoutSeconds(String header) {
        Matcher m = SECOND_PATTERN.matcher(header);
        if (m.find()) {
            try {
                return Math.max(60L, Math.min(Long.parseLong(m.group(1)), 86400L));
            } catch (NumberFormatException ignore) {
            }
        }
        return 3600L;
    }
}
