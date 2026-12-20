package nl.ecm.gateway.backend.filenet;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import com.filenet.api.collection.FolderSet;
import com.filenet.api.collection.IndependentObjectSet;
import com.filenet.api.core.Document;
import com.filenet.api.core.Folder;
import com.filenet.api.query.SearchSQL;
import com.filenet.api.query.SearchScope;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.SearchHit;
import nl.ecm.gateway.core.domain.SearchResult;
import nl.ecm.gateway.core.port.NodeSearchPort;

/**
 * Native IBM FileNet P8 5.7 CPE {@link SearchSQL} + {@link SearchScope} implementation of
 * {@link NodeSearchPort}.
 *
 * <p>Executes server-side queries directly in FileNet CPE (with {@code setMaxRecords} and
 * {@code setTimeLimit} safety guards) so searching across thousands of folders takes a single
 * millisecond-range call rather than thousands of WebDAV {@code PROPFIND} requests.
 */
@ApplicationScoped
public class FileNetSearchAdapter implements NodeSearchPort {

    private static final int QUERY_TIME_LIMIT_SECONDS = 10;

    @Inject
    FileNetExecutionBridge bridge;

    @Inject
    FileNetNodeMapper mapper;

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
        String safeTerm = sanitizeLikeLiteral(query);
        int cappedLimit = Math.max(1, Math.min(limit, 200));
        boolean wantFolders = !"document".equalsIgnoreCase(typeFilter);
        boolean wantDocuments = !"folder".equalsIgnoreCase(typeFilter);
        String fnFolderScope = toFileNetFolderScope(basePath);

        List<SearchHit> hits = bridge.execute(principal, os -> {
            List<SearchHit> found = new ArrayList<>();
            SearchScope scope = new SearchScope(os);

            if (wantFolders && found.size() < cappedLimit) {
                int remaining = cappedLimit - found.size();
                SearchSQL folderSql = buildFolderSearchSql(safeTerm, fnFolderScope, remaining);
                IndependentObjectSet fSet = scope.fetchObjects(folderSql, remaining, null, Boolean.FALSE);
                Iterator<?> it = fSet.iterator();
                while (it.hasNext() && found.size() < cappedLimit) {
                    Object item = it.next();
                    if (item instanceof Folder folder) {
                        String pathName = folder.get_PathName();
                        DavPath davPath = DavPath.of(pathName == null ? "/" : pathName);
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
            }

            if (wantDocuments && found.size() < cappedLimit) {
                int remaining = cappedLimit - found.size();
                SearchSQL docSql = buildDocumentSearchSql(safeTerm, fnFolderScope, remaining);
                IndependentObjectSet dSet = scope.fetchObjects(docSql, remaining, null, Boolean.FALSE);
                Iterator<?> it = dSet.iterator();
                while (it.hasNext() && found.size() < cappedLimit) {
                    Object item = it.next();
                    if (item instanceof Document doc) {
                        String title = doc.get_Name() != null ? doc.get_Name() : "document";
                        String folderPath = resolveFirstParentPath(doc);
                        DavPath docPath = DavPath.of(folderPath).resolve(title);
                        String verLabel = (doc.get_MajorVersionNumber() != null ? doc.get_MajorVersionNumber() : 1)
                                + "." + (doc.get_MinorVersionNumber() != null ? doc.get_MinorVersionNumber() : 0);
                        long size = doc.get_ContentSize() != null ? doc.get_ContentSize().longValue() : 0L;
                        Instant mod = mapper.toInstant(doc.get_DateLastModified());
                        found.add(new SearchHit(
                                doc.get_Id() == null ? docPath.value() : doc.get_Id().toString(),
                                docPath.value(),
                                docPath.parent().value(),
                                title,
                                false,
                                mapper.safeString(doc.get_MimeType(), "application/octet-stream"),
                                size,
                                verLabel,
                                mod,
                                "documentTitle",
                                Map.of()
                        ));
                    }
                }
            }
            return found;
        });

        long elapsedMs = Math.max(0L, (System.nanoTime() - startNs) / 1_000_000L);
        return new SearchResult(
                query,
                basePath.value(),
                "filenet-search-sql",
                elapsedMs,
                hits.size(),
                hits.size() >= cappedLimit,
                List.copyOf(hits)
        );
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

    private static String escapeSingleQuotes(String value) {
        return value.replace("'", "''");
    }

    private static String toFileNetFolderScope(DavPath basePath) {
        return (basePath == null || basePath.isRoot()) ? "/" : basePath.value();
    }

    private static String resolveFirstParentPath(Document doc) {
        try {
            FolderSet folders = doc.get_FoldersFiledIn();
            if (folders != null) {
                Iterator<?> it = folders.iterator();
                if (it.hasNext() && it.next() instanceof Folder parent && parent.get_PathName() != null) {
                    return parent.get_PathName();
                }
            }
        } catch (Exception ignored) {
            // Fall back to root if FoldersFiledIn is unavailable
        }
        return "/";
    }
}
