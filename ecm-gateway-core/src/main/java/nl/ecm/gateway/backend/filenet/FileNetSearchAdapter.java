package nl.ecm.gateway.backend.filenet;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.filenet.api.collection.FolderSet;
import com.filenet.api.collection.IndependentObjectSet;
import com.filenet.api.core.Document;
import com.filenet.api.core.Folder;
import com.filenet.api.query.SearchSQL;
import com.filenet.api.query.SearchScope;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchHit;
import nl.ecm.gateway.core.domain.SearchResult;
import nl.ecm.gateway.core.port.NodeSearchPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Native IBM FileNet P8 5.7 CPE {@link SearchSQL} + {@link SearchScope} implementation of
 * {@link NodeSearchPort}.
 *
 * <p>Executes server-side queries directly in FileNet CPE (with {@code setMaxRecords} and
 * {@code setTimeLimit} safety guards) so searching across thousands of folders takes a single
 * millisecond-range call rather than thousands of WebDAV {@code PROPFIND} requests.
 */
public class FileNetSearchAdapter implements NodeSearchPort {

    private static final Logger LOG = LoggerFactory.getLogger(FileNetSearchAdapter.class);
    private static final int QUERY_TIME_LIMIT_SECONDS = 10;

    private final GatewayConfig config;
    private final FNClient fnClient;
    private final FileNetNodeMapper mapper;

    public FileNetSearchAdapter(GatewayConfig config, FNClient fnClient, FileNetNodeMapper mapper) {
        this.config = config;
        this.fnClient = fnClient;
        this.mapper = mapper;
    }

    @Override
    public String backendName() {
        return "filenet";
    }

    @Override
    public SearchResult search(
            GatewayPrincipal principal,
            DavPath basePath,
            String query,
            String typeFilter,
            int limit
    ) {
        long startNs = System.nanoTime();
        String safeLikeTerm = sanitizeLikeLiteral(query);
        String safeCbrTerm = sanitizeCbrTerm(query);
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        if (safeLikeTerm.isBlank() && safeCbrTerm.isBlank()) {
            return new SearchResult(
                    query,
                    basePath == null ? "/" : basePath.value(),
                    "filenet-search-sql",
                    0L,
                    0,
                    false,
                    List.of()
            );
        }
        boolean wantFolders = !"document".equalsIgnoreCase(typeFilter);
        boolean wantDocuments = !"folder".equalsIgnoreCase(typeFilter);
        String fnFolderScope = toFileNetFolderScope(basePath);
        boolean[] cbrSucceeded = {false};

        List<SearchHit> hits = fnClient.execute(principal, os -> {
            List<SearchHit> found = new ArrayList<>();
            SearchScope scope = new SearchScope(os);

            if (wantFolders && !safeLikeTerm.isBlank() && found.size() < cappedLimit) {
                int remaining = cappedLimit - found.size();
                SearchSQL folderSql = buildFolderSearchSql(safeLikeTerm, fnFolderScope, remaining);
                IndependentObjectSet fSet = scope.fetchObjects(folderSql, remaining, FNClient.folderSearchFilter(), Boolean.FALSE);
                for (Folder folder : FNClient.toList(fSet, Folder.class)) {
                    if (found.size() >= cappedLimit) {
                        break;
                    }
                    String pathName = folder.get_PathName();
                    Optional<DavPath> mapped = fnClient.fromFileNetPath(pathName);
                    if (mapped.isEmpty()) {
                        continue;
                    }
                    DavPath davPath = mapped.get();
                    found.add(new SearchHit(
                            folder.get_Id() == null ? davPath.value() : folder.get_Id().toString(),
                            davPath.value(),
                            davPath.parent().value(),
                            folder.get_FolderName() == null ? davPath.name() : folder.get_FolderName(),
                            true,
                            "",
                            0L,
                            "",
                            mapper.toInstant(folder.get_DateLastModified()),
                            "folderName",
                            Map.of()
                    ));
                }
            }

            if (wantDocuments && found.size() < cappedLimit) {
                Set<String> seenIds = new LinkedHashSet<>();
                boolean useCbr = config != null && config.filenet() != null && config.filenet().cbrEnabled();
                if (useCbr && !safeCbrTerm.isBlank()) {
                    try {
                        int remaining = cappedLimit - found.size();
                        SearchSQL cbrSql = buildCbrDocumentSearchSql(safeCbrTerm, fnFolderScope, remaining);
                        collectDocuments(scope.fetchObjects(cbrSql, remaining, FNClient.documentSearchFilter(), Boolean.FALSE), found, seenIds, cappedLimit, "filenet-cbr-fulltext");
                        cbrSucceeded[0] = true;
                    } catch (Exception e) {
                        LOG.warn("FileNet CBR CONTAINS query failed (falling back to DocumentTitle LIKE): {}", e.getMessage());
                    }
                }
                if (!safeLikeTerm.isBlank() && found.size() < cappedLimit) {
                    int remaining = cappedLimit - found.size();
                    SearchSQL docSql = buildDocumentSearchSql(safeLikeTerm, fnFolderScope, remaining);
                    collectDocuments(scope.fetchObjects(docSql, remaining, FNClient.documentSearchFilter(), Boolean.FALSE), found, seenIds, cappedLimit, "documentTitle");
                }
            }
            return found;
        });

        long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        return new SearchResult(
                query,
                basePath == null ? "/" : basePath.value(),
                cbrSucceeded[0] ? "filenet-cbr-opensearch" : "filenet-search-sql",
                elapsedMs,
                hits.size(),
                hits.size() >= cappedLimit,
                List.copyOf(hits)
        );
    }

    private void collectDocuments(
            IndependentObjectSet dSet,
            List<SearchHit> found,
            Set<String> seenIds,
            int cappedLimit,
            String matchedIn
    ) {
        for (Document doc : FNClient.toList(dSet, Document.class)) {
            if (found.size() >= cappedLimit) {
                break;
            }
            String title = doc.get_Name() != null ? doc.get_Name() : "document";
            Optional<DavPath> parentInScope = resolveFirstScopedParentPath(doc);
            if (parentInScope.isEmpty()) {
                continue;
            }
            DavPath docPath = parentInScope.get().resolve(title);
            String id = doc.get_Id() == null ? docPath.value() : doc.get_Id().toString();
            if (!seenIds.add(id)) {
                continue;
            }
            String verLabel = (doc.get_MajorVersionNumber() != null ? doc.get_MajorVersionNumber() : 1)
                    + "." + (doc.get_MinorVersionNumber() != null ? doc.get_MinorVersionNumber() : 0);
            long size = doc.get_ContentSize() != null ? doc.get_ContentSize().longValue() : 0L;
            Instant mod = mapper.toInstant(doc.get_DateLastModified());
            found.add(new SearchHit(
                    id,
                    docPath.value(),
                    docPath.parent().value(),
                    title,
                    false,
                    mapper.safeString(doc.get_MimeType(), "application/octet-stream"),
                    size,
                    verLabel,
                    mod,
                    matchedIn,
                    Map.of()
            ));
        }
    }

    /**
     * Builds an IBM FileNet P8 native CBR {@code SearchSQL} using {@code CONTAINS(d.*, '...')}
     * backed by CPE's OpenSearch/Elasticsearch cluster (with native FileNet ACL enforcement).
     */
    public static SearchSQL buildCbrDocumentSearchSql(String escapedTerm, String folderScope, int maxRecords) {
        StringBuilder where = new StringBuilder("d.IsCurrentVersion = TRUE AND CONTAINS(d.*, '")
                .append(escapeSingleQuotes(escapedTerm)).append("')");
        if (folderScope != null && !folderScope.isBlank() && !"/".equals(folderScope)) {
            where.append(" AND d.This INSUBFOLDER '").append(escapeSingleQuotes(folderScope)).append("'");
        }
        SearchSQL sql = new SearchSQL();
        sql.setSelectList("d.Id, d.DocumentTitle, d.Name, d.MimeType, d.ContentSize, d.DateLastModified, d.MajorVersionNumber, d.MinorVersionNumber, d.FoldersFiledIn");
        sql.setFromClauseInitialValue("Document", "d", true);
        sql.setWhereClause(where.toString());
        sql.setMaxRecords(maxRecords);
        sql.setTimeLimit(QUERY_TIME_LIMIT_SECONDS);
        return sql;
    }

    public static SearchSQL buildDocumentSearchSql(String escapedLikeTerm, String folderScope, int maxRecords) {
        StringBuilder where = new StringBuilder("IsCurrentVersion = TRUE AND DocumentTitle LIKE '%")
                .append(escapedLikeTerm).append("%'");
        if (folderScope != null && !folderScope.isBlank() && !"/".equals(folderScope)) {
            where.append(" AND This INSUBFOLDER '").append(escapeSingleQuotes(folderScope)).append("'");
        }
        SearchSQL sql = new SearchSQL();
        sql.setSelectList("Id, DocumentTitle, Name, MimeType, ContentSize, DateLastModified, MajorVersionNumber, MinorVersionNumber, FoldersFiledIn");
        sql.setFromClauseInitialValue("Document", null, true);
        sql.setWhereClause(where.toString());
        sql.setMaxRecords(maxRecords);
        sql.setTimeLimit(QUERY_TIME_LIMIT_SECONDS);
        return sql;
    }

    public static SearchSQL buildFolderSearchSql(String escapedLikeTerm, String folderScope, int maxRecords) {
        StringBuilder where = new StringBuilder("FolderName LIKE '%").append(escapedLikeTerm).append("%'");
        if (folderScope != null && !folderScope.isBlank() && !"/".equals(folderScope)) {
            where.append(" AND This INSUBFOLDER '").append(escapeSingleQuotes(folderScope)).append("'");
        }
        SearchSQL sql = new SearchSQL();
        sql.setSelectList("Id, FolderName, PathName, DateLastModified");
        sql.setFromClauseInitialValue("Folder", null, true);
        sql.setWhereClause(where.toString());
        sql.setMaxRecords(maxRecords);
        sql.setTimeLimit(QUERY_TIME_LIMIT_SECONDS);
        return sql;
    }

    public static String sanitizeLikeLiteral(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > 128) {
            trimmed = trimmed.substring(0, 128);
        }
        // Strip SQL LIKE wildcards and escape single quotes to prevent SQL injection / full scans
        String cleaned = trimmed.replace("%", "").replace("_", "").replace("*", "");
        return escapeSingleQuotes(cleaned);
    }

    public static String sanitizeCbrTerm(String raw) {
        if (raw == null) {
            return "";
        }
        String trimmed = raw.trim();
        if (trimmed.length() > 128) {
            trimmed = trimmed.substring(0, 128);
        }
        // Strip Lucene/CBR operators to prevent query-syntax injection or wildcard/fuzzy DoS in CONTAINS(d.*, '...')
        StringBuilder sb = new StringBuilder(trimmed.length());
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if ("+-&|!(){}[]^\"~*?:\\/".indexOf(c) >= 0 || c < 0x20) {
                sb.append(' ');
            } else {
                sb.append(c);
            }
        }
        return sb.toString().replaceAll("\\s+", " ").trim();
    }

    private static String escapeSingleQuotes(String value) {
        return value.replace("'", "''");
    }

    private String toFileNetFolderScope(DavPath basePath) {
        return fnClient != null ? fnClient.toFileNetPath(basePath) : ((basePath == null || basePath.isRoot()) ? "/" : basePath.value());
    }

    private Optional<DavPath> resolveFirstScopedParentPath(Document doc) {
        try {
            FolderSet folders = doc.get_FoldersFiledIn();
            for (Folder f : FNClient.toList(folders, Folder.class)) {
                String p = f.get_PathName();
                if (p != null && !p.isBlank()) {
                    Optional<DavPath> mapped = fnClient.fromFileNetPath(p);
                    if (mapped.isPresent()) {
                        return mapped;
                    }
                }
            }
        } catch (Exception ignored) {
            // Fall through when FoldersFiledIn is unavailable
        }
        return "/".equals(fnClient.configuredRootFolder()) ? Optional.of(DavPath.ROOT) : Optional.empty();
    }
}
