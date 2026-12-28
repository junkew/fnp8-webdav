package nl.ecm.gateway.core.domain;

import java.time.Instant;

/**
 * Optional, injection-safe push-down filter hint extracted from OData {@code $filter} queries so
 * enterprise backends such as IBM FileNet P8 CPE can execute server-side {@code SearchSQL}
 * predicates ({@code INFOLDER}, {@code LIKE}, {@code DateLastModified >=}) instead of fetching
 * thousands of children into JVM memory.
 *
 * <p>Callers always apply the full in-process OData filter after retrieval, so a backend may safely
 * satisfy a subset of hints (or ignore them completely).
 */
public record ChildQueryHint(
        String namePrefix,
        String nameContains,
        Instant modifiedAfter,
        boolean includeFolders,
        boolean includeDocuments,
        int maxItems
) {

    public static final ChildQueryHint NONE = new ChildQueryHint(null, null, null, true, true, 5_000);

    public ChildQueryHint {
        namePrefix = trimOrNull(namePrefix);
        nameContains = trimOrNull(nameContains);
        maxItems = Math.max(1, Math.min(maxItems <= 0 ? 5_000 : maxItems, 5_000));
    }

    public boolean hasServerSideFilter() {
        return namePrefix != null
                || nameContains != null
                || modifiedAfter != null
                || !includeFolders
                || !includeDocuments;
    }

    private static String trimOrNull(String raw) {
        if (raw == null) {
            return null;
        }
        String t = raw.trim();
        return t.isEmpty() ? null : t;
    }
}
