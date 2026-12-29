package nl.ecm.gateway.backend.filenet;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import com.filenet.api.collection.FolderSet;
import com.filenet.api.collection.IndependentObjectSet;
import com.filenet.api.constants.AutoClassify;
import com.filenet.api.constants.AutoUniqueName;
import com.filenet.api.constants.CheckinType;
import com.filenet.api.constants.DefineSecurityParentage;
import com.filenet.api.constants.RefreshMode;
import com.filenet.api.constants.ReservationType;
import com.filenet.api.core.ContentTransfer;
import com.filenet.api.core.Document;
import com.filenet.api.core.Factory;
import com.filenet.api.core.Folder;
import com.filenet.api.core.IndependentObject;
import com.filenet.api.core.IndependentlyPersistableObject;
import com.filenet.api.core.ObjectStore;
import com.filenet.api.core.ReferentialContainmentRelationship;
import com.filenet.api.core.UpdatingBatch;
import com.filenet.api.core.VersionSeries;
import com.filenet.api.property.Properties;
import com.filenet.api.property.PropertyFilter;
import com.filenet.api.query.SearchSQL;
import com.filenet.api.query.SearchScope;
import com.filenet.api.util.Id;
import nl.ecm.gateway.backend.filenet.FNClient.AuthenticatedScope;
import nl.ecm.gateway.core.config.GatewayConfig;
import nl.ecm.gateway.core.domain.ChildQueryHint;
import nl.ecm.gateway.core.domain.DavCollection;
import nl.ecm.gateway.core.domain.DavContentStream;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavException;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavPropertyUpdate;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.domain.GatewayPrincipal;
import nl.ecm.gateway.core.domain.VersioningPolicy;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.port.DavVersionRepository;
import nl.ecm.gateway.core.service.MimeTypeResolver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Slim IBM FileNet P8 5.7 {@link DavRepository} + {@link DavVersionRepository} adapter.
 *
 * <p>Delegates node/property mapping to {@link FileNetNodeMapper}, version lifecycle operations
 * to {@link FileNetVersionOperations}, and visibility/junk filtering to {@code FilteringDavRepository}.
 */
public class FileNetDavRepository implements DavRepository, DavVersionRepository {

    private static final Logger LOG = LoggerFactory.getLogger(FileNetDavRepository.class);
    private static final String DAV_NS = "DAV:";
    private static final String WIN32_NS = "urn:schemas-microsoft-com:";
    private static final int MAX_LIST_CHILDREN = 5_000;

    private final GatewayConfig config;
    private final FNClient fnClient;
    private final FileNetNodeMapper mapper;
    private final FileNetVersionOperations versions;

    public FileNetDavRepository(
            GatewayConfig config,
            FNClient fnClient,
            FileNetNodeMapper mapper,
            FileNetVersionOperations versions
    ) {
        this.config = config;
        this.fnClient = fnClient;
        this.mapper = mapper;
        this.versions = versions;
    }

    @Override
    public String backendName() {
        return "filenet";
    }

    @Override
    public Set<String> aliases() {
        return Set.of("p8", "ibm-filenet");
    }

    @Override
    public boolean isReadOnly() {
        return fnClient.environmentConfig().readOnly();
    }

    @Override
    public VersioningPolicy versioningPolicy() {
        return config.versioning().policy();
    }

    @Override
    public Optional<DavNode> find(GatewayPrincipal principal, DavPath path) {
        Optional<DavNode> cached = fnClient.getCachedNode(principal, path);
        if (cached.isPresent()) {
            return cached;
        }
        Optional<DavNode> resolved = fnClient.execute(principal, os -> resolveNode(principal, os, path));
        resolved.ifPresent(node -> fnClient.putCachedNode(principal, path, node));
        return resolved;
    }

    @Override
    public Optional<DavNode> findById(GatewayPrincipal principal, String id) {
        String normalized = DavRepository.normalizeNodeId(id);
        if (normalized.isEmpty()) {
            return Optional.empty();
        }
        if ("root".equalsIgnoreCase(normalized)) {
            return find(principal, DavPath.ROOT);
        }
        Id fnId;
        try {
            UUID.fromString(normalized);
            fnId = new Id("{" + normalized + "}");
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        return fnClient.execute(principal, os -> {
            // Fast path 1: direct FileNet Document GUID fetch (1 SOAP call)
            try {
                Document doc = Factory.Document.fetchInstance(os, fnId, null);
                Document current = mapper.resolveCurrentVersion(os, doc);
                Optional<DavPath> parentPath = resolveFirstScopedParentPath(current);
                if (parentPath.isPresent()) {
                    String title = mapper.safeString(current.get_Name(), normalized);
                    DavPath docPath = parentPath.get().resolve(title);
                    DavDocument mapped = mapper.toDocument(docPath, title, current);
                    fnClient.putCachedNode(principal, docPath, mapped);
                    return Optional.of(mapped);
                }
            } catch (RuntimeException e) {
                if (!FNClient.isNotFound(e)) {
                    throw FNClient.mapFileNetException(e);
                }
            }
            // Fast path 2: direct FileNet Folder GUID fetch (1 SOAP call)
            try {
                Folder folder = Factory.Folder.fetchInstance(os, fnId, null);
                Optional<DavPath> davPath = fnClient.fromFileNetPath(folder.get_PathName());
                if (davPath.isPresent()) {
                    DavCollection mapped = mapper.toCollection(davPath.get(), folder);
                    fnClient.putCachedFolderId(principal, folder.get_PathName(), folder.get_Id());
                    fnClient.putCachedNode(principal, davPath.get(), mapped);
                    return Optional.of(mapped);
                }
            } catch (RuntimeException e) {
                if (!FNClient.isNotFound(e)) {
                    throw FNClient.mapFileNetException(e);
                }
            }
            return Optional.empty();
        });
    }

    @Override
    public List<DavNode> listModifiedSince(
            GatewayPrincipal principal,
            DavPath rootPath,
            Instant since,
            int maxItems
    ) {
        DavPath scopePath = rootPath == null ? DavPath.ROOT : rootPath;
        int cap = Math.max(1, Math.min(maxItems, 2_000));
        String fnFolderScope = toFileNetPath(scopePath);
        String sinceLiteral = since == null ? null
                : DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC).format(since);
        return fnClient.execute(principal, os -> {
            List<DavNode> out = new ArrayList<>();
            SearchScope scope = new SearchScope(os);
            List<String> folderPredicates = new ArrayList<>();
            if (sinceLiteral != null) {
                folderPredicates.add("DateLastModified >= " + sinceLiteral);
            }
            if (!"/".equals(fnFolderScope)) {
                folderPredicates.add("This INSUBFOLDER '" + fnFolderScope.replace("'", "''") + "'");
            }
            SearchSQL folderSql = new SearchSQL();
            folderSql.setSelectList("Id, FolderName, PathName, DateCreated, DateLastModified");
            folderSql.setFromClauseInitialValue("Folder", null, true);
            if (!folderPredicates.isEmpty()) {
                folderSql.setWhereClause(String.join(" AND ", folderPredicates));
            }
            folderSql.setOrderByClause("DateLastModified ASC");
            folderSql.setMaxRecords(cap);
            IndependentObjectSet fSet = scope.fetchObjects(folderSql, cap, FNClient.folderSearchFilter(), Boolean.FALSE);
            for (Folder folder : FNClient.toListBounded(fSet, Folder.class, fnClient.defaultPageSize(), cap)) {
                Optional<DavPath> mappedPath = fnClient.fromFileNetPath(folder.get_PathName());
                if (mappedPath.isPresent()) {
                    out.add(mapper.toCollection(mappedPath.get(), folder));
                }
            }

            int remaining = Math.max(0, cap - out.size());
            if (remaining > 0) {
                StringBuilder docWhere = new StringBuilder("IsCurrentVersion = TRUE");
                if (sinceLiteral != null) {
                    docWhere.append(" AND DateLastModified >= ").append(sinceLiteral);
                }
                if (!"/".equals(fnFolderScope)) {
                    docWhere.append(" AND This INSUBFOLDER '").append(fnFolderScope.replace("'", "''")).append("'");
                }
                SearchSQL docSql = new SearchSQL();
                docSql.setSelectList("Id, DocumentTitle, Name, MimeType, ContentSize, DateCreated, DateLastModified, MajorVersionNumber, MinorVersionNumber, IsReserved, FoldersFiledIn");
                docSql.setFromClauseInitialValue("Document", null, true);
                docSql.setWhereClause(docWhere.toString());
                docSql.setOrderByClause("DateLastModified ASC");
                docSql.setMaxRecords(remaining);
                IndependentObjectSet dSet = scope.fetchObjects(docSql, remaining, FNClient.documentSearchFilter(), Boolean.FALSE);
                for (Document doc : FNClient.toListBounded(dSet, Document.class, fnClient.defaultPageSize(), remaining)) {
                    Optional<DavPath> parentPath = resolveFirstScopedParentPath(doc);
                    if (parentPath.isPresent()) {
                        String name = mapper.safeString(doc.get_Name(), "document");
                        out.add(mapper.toDocument(parentPath.get().resolve(name), name, doc));
                    }
                }
            }
            out.sort(Comparator.comparing(n -> n.lastModifiedAt() == null ? Instant.EPOCH : n.lastModifiedAt()));
            return out.size() > cap ? List.copyOf(out.subList(0, cap)) : List.copyOf(out);
        });
    }

    private Optional<DavPath> resolveFirstScopedParentPath(Document doc) {
        FolderSet folders = doc.get_FoldersFiledIn();
        if (folders == null) {
            return Optional.empty();
        }
        for (Folder f : FNClient.toList(folders, Folder.class)) {
            Optional<DavPath> mapped = fnClient.fromFileNetPath(f.get_PathName());
            if (mapped.isPresent()) {
                return mapped;
            }
        }
        return Optional.empty();
    }

    @Override
    public List<DavNode> listChildren(GatewayPrincipal principal, DavPath collectionPath) {
        return fnClient.execute(principal, os -> {
            Folder folder = fetchFolderOrThrow(os, collectionPath);
            fnClient.putCachedFolderId(principal, toFileNetPath(collectionPath), folder.get_Id());
            List<DavNode> children = new ArrayList<>();
            int pageSize = fnClient.defaultPageSize();

            for (Folder sub : FNClient.toListBounded(folder.get_SubFolders(), Folder.class, pageSize, MAX_LIST_CHILDREN)) {
                DavPath subPath = collectionPath.resolve(sub.get_FolderName());
                DavCollection col = mapper.toCollection(subPath, sub);
                fnClient.putCachedFolderId(principal, toFileNetPath(subPath), sub.get_Id());
                fnClient.putCachedNode(principal, subPath, col);
                children.add(col);
            }

            int remaining = Math.max(0, MAX_LIST_CHILDREN - children.size());
            for (ReferentialContainmentRelationship rcr : FNClient.toListBounded(
                    folder.get_Containees(), ReferentialContainmentRelationship.class, pageSize, remaining)) {
                String containmentName = rcr.get_ContainmentName();
                IndependentObject head = rcr.get_Head();
                if (head instanceof Document doc && containmentName != null && !containmentName.isBlank()) {
                    Document current = mapper.resolveCurrentVersion(os, doc);
                    DavPath docPath = collectionPath.resolve(containmentName);
                    DavDocument mapped = mapper.toDocument(docPath, containmentName, current);
                    fnClient.putCachedNode(principal, docPath, mapped);
                    children.add(mapped);
                }
            }

            children.sort(Comparator.comparing(DavNode::path));
            return children;
        });
    }

    @Override
    public List<DavNode> queryChildren(
            GatewayPrincipal principal,
            DavPath collectionPath,
            ChildQueryHint hint
    ) {
        if (hint == null || !hint.hasServerSideFilter()) {
            return listChildren(principal, collectionPath);
        }
        String fnFolder = toFileNetPath(collectionPath);
        int cap = hint.maxItems();
        return fnClient.execute(principal, os -> {
            List<DavNode> children = new ArrayList<>();
            SearchScope scope = new SearchScope(os);
            int pageSize = fnClient.defaultPageSize();

            if (hint.includeFolders() && children.size() < cap) {
                SearchSQL folderSql = buildPushdownFolderSql(fnFolder, hint, cap - children.size());
                IndependentObjectSet fSet = scope.fetchObjects(folderSql, cap - children.size(),
                        FNClient.folderSearchFilter(), Boolean.FALSE);
                for (Folder sub : FNClient.toListBounded(fSet, Folder.class, pageSize, cap - children.size())) {
                    String name = mapper.safeString(sub.get_FolderName(), "");
                    if (name.isBlank()) {
                        continue;
                    }
                    DavPath subPath = collectionPath.resolve(name);
                    DavCollection col = mapper.toCollection(subPath, sub);
                    fnClient.putCachedFolderId(principal, toFileNetPath(subPath), sub.get_Id());
                    fnClient.putCachedNode(principal, subPath, col);
                    children.add(col);
                }
            }

            if (hint.includeDocuments() && children.size() < cap) {
                int remaining = cap - children.size();
                SearchSQL docSql = buildPushdownDocumentSql(fnFolder, hint, remaining);
                IndependentObjectSet dSet = scope.fetchObjects(docSql, remaining,
                        FNClient.documentSearchFilter(), Boolean.FALSE);
                for (Document doc : FNClient.toListBounded(dSet, Document.class, pageSize, remaining)) {
                    String name = mapper.safeString(doc.get_Name(), "");
                    if (name.isBlank()) {
                        continue;
                    }
                    DavPath docPath = collectionPath.resolve(name);
                    DavDocument mapped = mapper.toDocument(docPath, name, doc);
                    fnClient.putCachedNode(principal, docPath, mapped);
                    children.add(mapped);
                }
            }

            children.sort(Comparator.comparing(DavNode::path));
            return children;
        });
    }

    /**
     * Builds an injection-safe FileNet P8 {@code SearchSQL} for direct child folders matching an
     * OData {@link ChildQueryHint}.
     */
    public static SearchSQL buildPushdownFolderSql(String fnFolderPath, ChildQueryHint hint, int maxRecords) {
        List<String> where = new ArrayList<>();
        where.add("This INFOLDER '" + escapeSqlString(fnFolderPath) + "'");
        appendLikeAndDatePredicates(where, "FolderName", hint);
        SearchSQL sql = new SearchSQL();
        sql.setSelectList("Id, FolderName, PathName, DateCreated, DateLastModified");
        sql.setFromClauseInitialValue("Folder", null, true);
        sql.setWhereClause(String.join(" AND ", where));
        sql.setMaxRecords(Math.max(1, maxRecords));
        return sql;
    }

    /**
     * Builds an injection-safe FileNet P8 {@code SearchSQL} for direct child documents matching an
     * OData {@link ChildQueryHint}.
     */
    public static SearchSQL buildPushdownDocumentSql(String fnFolderPath, ChildQueryHint hint, int maxRecords) {
        List<String> where = new ArrayList<>();
        where.add("IsCurrentVersion = TRUE");
        where.add("This INFOLDER '" + escapeSqlString(fnFolderPath) + "'");
        appendLikeAndDatePredicates(where, "DocumentTitle", hint);
        SearchSQL sql = new SearchSQL();
        sql.setSelectList("Id, DocumentTitle, Name, MimeType, ContentSize, DateCreated, DateLastModified, MajorVersionNumber, MinorVersionNumber, IsReserved");
        sql.setFromClauseInitialValue("Document", null, true);
        sql.setWhereClause(String.join(" AND ", where));
        sql.setMaxRecords(Math.max(1, maxRecords));
        return sql;
    }

    private static void appendLikeAndDatePredicates(List<String> where, String nameColumn, ChildQueryHint hint) {
        if (hint.namePrefix() != null) {
            String safe = FileNetSearchAdapter.sanitizeLikeLiteral(hint.namePrefix());
            if (!safe.isEmpty()) {
                where.add(nameColumn + " LIKE '" + safe + "%'");
            }
        }
        if (hint.nameContains() != null) {
            String safe = FileNetSearchAdapter.sanitizeLikeLiteral(hint.nameContains());
            if (!safe.isEmpty()) {
                where.add(nameColumn + " LIKE '%" + safe + "%'");
            }
        }
        if (hint.modifiedAfter() != null) {
            String iso = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'")
                    .withZone(ZoneOffset.UTC)
                    .format(hint.modifiedAfter());
            where.add("DateLastModified >= " + iso);
        }
    }

    private static String escapeSqlString(String raw) {
        return raw == null ? "/" : raw.replace("'", "''");
    }

    @Override
    public DavContentStream openContent(GatewayPrincipal principal, DavPath documentPath) {
        AuthenticatedScope scope = fnClient.openScope(principal);
        try {
            ObjectStore os = scope.objectStore();
            Document doc = resolveDocumentByCacheOrPath(principal, os, documentPath);
            Document activeDoc = mapper.resolveReadableDocument(doc);
            ContentTransfer ct = mapper.findFirstContentTransfer(activeDoc);
            if (ct == null) {
                scope.close();
                return new DavContentStream(
                        InputStream.nullInputStream(),
                        mapper.safeString(activeDoc.get_MimeType(), "application/octet-stream"),
                        0L,
                        mapper.buildDocumentEtag(activeDoc),
                        mapper.toInstant(activeDoc.get_DateLastModified())
                );
            }

            InputStream stream = ct.accessContentStream();
            long length = ct.get_ContentSize() != null ? ct.get_ContentSize().longValue() : -1L;
            String mime = mapper.safeString(ct.get_ContentType(),
                    mapper.safeString(activeDoc.get_MimeType(), "application/octet-stream"));
            return new DavContentStream(
                    stream,
                    mime,
                    length,
                    mapper.buildDocumentEtag(activeDoc),
                    mapper.toInstant(activeDoc.get_DateLastModified()),
                    scope::close
            );
        } catch (RuntimeException e) {
            scope.close();
            throw FNClient.mapFileNetException(e);
        }
    }

    @Override
    public DavDocument putDocument(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType,
            String heldLockToken
    ) {
        requireWritable();
        if (documentPath.isRoot()) {
            throw DavException.methodNotAllowed("Cannot PUT to root folder");
        }
        String mime = MimeTypeResolver.resolve(contentType, documentPath.name());
        VersioningPolicy policy = versioningPolicy();

        DavDocument saved = fnClient.execute(principal, os -> {
            // Always resolve write target via parent folder + RCR (never a stale pod-local GUID cache
            // that could overwrite a moved document on another pod).
            Id parentId = resolveFolderIdOrConflict(principal, os, documentPath.parent());
            Optional<Document> existing = findDocumentInFolder(os, parentId, documentPath.name());

            if (existing.isPresent()) {
                Document doc = mapper.resolveCurrentVersion(os, existing.get());
                boolean reserved = Boolean.TRUE.equals(doc.get_IsReserved());

                if (policy == VersioningPolicy.LOCK_BASED && reserved) {
                    return versions.updateReservationContent(documentPath, doc, content, contentLength, mime);
                }

                Document reservation;
                boolean createdNewReservation = false;
                if (reserved) {
                    reservation = (Document) doc.get_Reservation();
                    if (reservation == null) {
                        throw DavException.conflict("Document is checked out but reservation is not accessible: " + documentPath);
                    }
                } else {
                    doc.checkout(ReservationType.EXCLUSIVE, null, null, null);
                    doc.save(RefreshMode.REFRESH);
                    reservation = (Document) doc.get_Reservation();
                    if (reservation == null) {
                        throw DavException.internalError("FileNet checkout did not return a Reservation for " + documentPath, null);
                    }
                    createdNewReservation = true;
                }
                try {
                    attachContentForLength(reservation, content, contentLength, mime, documentPath.name());
                    CheckinType checkinType = (policy == VersioningPolicy.MINOR_ON_PUT)
                            ? CheckinType.MINOR_VERSION
                            : (config.versioning().checkinAsMajorVersion()
                                    ? CheckinType.MAJOR_VERSION : CheckinType.MINOR_VERSION);
                    reservation.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, checkinType);
                    reservation.save(RefreshMode.REFRESH);
                    return mapper.toDocument(documentPath, documentPath.name(), reservation);
                } catch (RuntimeException e) {
                    if (createdNewReservation) {
                        try {
                            reservation.delete();
                            reservation.save(RefreshMode.NO_REFRESH);
                        } catch (Exception cleanupErr) {
                            LOG.warn("Failed cleaning up dangling Reservation on {}: {}", documentPath, cleanupErr.getMessage());
                        }
                    }
                    throw e;
                }
            }

            Document created = Factory.Document.createInstance(os, config.filenet().defaultDocumentClass());
            created.getProperties().putValue("DocumentTitle", documentPath.name());
            attachContentForLength(created, content, contentLength, mime, documentPath.name());
            CheckinType initialCheckin = (policy == VersioningPolicy.MINOR_ON_PUT
                    && (contentLength == 0 || heldLockToken != null))
                    ? CheckinType.MINOR_VERSION : CheckinType.MAJOR_VERSION;
            created.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, initialCheckin);

            Folder parentRef = Factory.Folder.getInstance(os, null, parentId);
            ReferentialContainmentRelationship rcr = parentRef.file(
                    created, AutoUniqueName.NOT_AUTO_UNIQUE, documentPath.name(),
                    DefineSecurityParentage.DEFINE_SECURITY_PARENTAGE
            );
            UpdatingBatch batch = fnClient.createUpdatingBatch(os, RefreshMode.REFRESH);
            batch.add(created, null);
            batch.add(rcr, null);
            batch.updateBatch();
            return mapper.toDocument(documentPath, documentPath.name(), created);
        });
        fnClient.invalidatePath(documentPath, toFileNetPath(documentPath));
        fnClient.putCachedNode(principal, documentPath, saved);
        return saved;
    }

    private void attachContentForLength(
            Document target,
            InputStream content,
            long contentLength,
            String mime,
            String fileName
    ) {
        if (content != null && contentLength != 0) {
            // Handles both known positive length (>0) AND chunked/unknown length (<0) without discarding content
            mapper.attachContent(target, content, mime, fileName);
        } else {
            // Explicit 0-byte upload or truncation: replace ContentElements with empty 0-byte ContentTransfer
            mapper.attachContent(target, new ByteArrayInputStream(new byte[0]), mime, fileName);
        }
    }

    @Override
    public DavCollection createCollection(GatewayPrincipal principal, DavPath collectionPath) {
        requireWritable();
        if (collectionPath.isRoot()) {
            throw DavException.methodNotAllowed("Root collection already exists");
        }
        DavCollection createdCol = fnClient.execute(principal, os -> {
            if (tryFetchFolder(os, collectionPath, FNClient.folderNavigationFilter()).isPresent()) {
                throw DavException.methodNotAllowed("Collection already exists: " + collectionPath);
            }
            Id parentId = resolveFolderIdOrConflict(principal, os, collectionPath.parent());
            Folder parentRef = Factory.Folder.getInstance(os, null, parentId);
            Folder created = Factory.Folder.createInstance(os, null);
            created.set_Parent(parentRef);
            created.set_FolderName(collectionPath.name());
            created.save(RefreshMode.REFRESH);
            fnClient.putCachedFolderId(principal, toFileNetPath(collectionPath), created.get_Id());
            return mapper.toCollection(collectionPath, created);
        });
        fnClient.putCachedNode(principal, collectionPath, createdCol);
        return createdCol;
    }

    @Override
    public void delete(GatewayPrincipal principal, DavPath path) {
        requireWritable();
        if (path.isRoot()) {
            throw DavException.forbidden("Cannot delete root folder");
        }
        fnClient.execute(principal, os -> {
            Optional<Folder> folder = tryFetchFolder(os, path, FNClient.folderNavigationFilter());
            if (folder.isPresent()) {
                folder.get().delete();
                folder.get().save(RefreshMode.NO_REFRESH);
                return null;
            }
            Id parentId = resolveFolderIdOrThrow(principal, os, path.parent());
            ReferentialContainmentRelationship rcr = fnClient.findRcr(os, parentId, path.name())
                    .orElseThrow(() -> DavException.notFound("Resource not found: " + path));
            IndependentObject head = rcr.get_Head();
            boolean deleteVersionSeries = false;
            VersionSeries vs = null;
            if (head instanceof Document headDoc) {
                Document doc = Factory.Document.fetchInstance(os, headDoc.get_Id(), FNClient.documentDeleteFilter());
                // Multi-filed document safety: only delete the VersionSeries when filed in <= 1 folder.
                // When filed in multiple folders, delete ONLY this folder's RCR (unlink)!
                int folderCount = countFiledFolders(doc);
                if (folderCount <= 1) {
                    vs = doc.get_VersionSeries();
                    deleteVersionSeries = vs != null;
                } else {
                    LOG.info("Document '{}' is multi-filed in {} folders — unlinking RCR only without deleting VersionSeries",
                            path, folderCount);
                }
            }
            if (deleteVersionSeries) {
                vs.delete();
                vs.save(RefreshMode.NO_REFRESH);
            } else {
                rcr.delete();
                rcr.save(RefreshMode.NO_REFRESH);
            }
            return null;
        });
        fnClient.invalidatePath(path, toFileNetPath(path));
    }

    private static int countFiledFolders(Document doc) {
        try {
            FolderSet folders = doc.get_FoldersFiledIn();
            if (folders == null) {
                return 1;
            }
            int count = 0;
            var it = folders.iterator();
            while (it.hasNext()) {
                it.next();
                count++;
                if (count > 1) {
                    return count;
                }
            }
            return count;
        } catch (Exception e) {
            // Fail safe: if FoldersFiledIn cannot be read, unlink RCR only rather than destroying VersionSeries
            return 2;
        }
    }

    @Override
    public void copy(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        requireWritable();
        if (source.equals(destination) || source.isAncestorOf(destination)) {
            throw DavException.forbidden("Cannot copy resource into itself");
        }
        fnClient.execute(principal, os -> {
            Document srcDoc = resolveDocumentByCacheOrPath(principal, os, source);
            Id destParentId = resolveFolderIdOrConflict(principal, os, destination.parent());
            Folder destParent = Factory.Folder.getInstance(os, null, destParentId);

            Optional<ReferentialContainmentRelationship> existingDest = fnClient.findRcr(os, destParentId, destination.name());
            if (existingDest.isPresent()) {
                if (!overwrite) {
                    throw DavException.preconditionFailed("Destination exists", null);
                }
                existingDest.get().delete();
                existingDest.get().save(RefreshMode.NO_REFRESH);
            }

            Document copy = Factory.Document.createInstance(os, srcDoc.getClassName());
            copy.getProperties().putValue("DocumentTitle", destination.name());
            ContentTransfer ct = mapper.findFirstContentTransfer(srcDoc);
            if (ct != null) {
                try (InputStream in = ct.accessContentStream()) {
                    mapper.attachContent(copy, in, mapper.safeString(ct.get_ContentType(), "application/octet-stream"), destination.name());
                    copy.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, CheckinType.MAJOR_VERSION);
                    copy.save(RefreshMode.REFRESH);
                } catch (Exception e) {
                    throw DavException.internalError("Failed copying document content", e);
                }
            } else {
                copy.checkin(AutoClassify.DO_NOT_AUTO_CLASSIFY, CheckinType.MAJOR_VERSION);
                copy.save(RefreshMode.REFRESH);
            }

            ReferentialContainmentRelationship rcr = destParent.file(
                    copy, AutoUniqueName.NOT_AUTO_UNIQUE, destination.name(),
                    DefineSecurityParentage.DEFINE_SECURITY_PARENTAGE
            );
            rcr.save(RefreshMode.NO_REFRESH);
            return null;
        });
        fnClient.invalidatePath(destination, toFileNetPath(destination));
    }

    @Override
    public void move(GatewayPrincipal principal, DavPath source, DavPath destination, boolean overwrite) {
        requireWritable();
        if (source.isRoot()) {
            throw DavException.forbidden("Cannot move root folder");
        }
        fnClient.execute(principal, os -> {
            Optional<Folder> srcFolder = tryFetchFolder(os, source, FNClient.folderNavigationFilter());
            Id destParentId = resolveFolderIdOrConflict(principal, os, destination.parent());
            Folder destParent = Factory.Folder.getInstance(os, null, destParentId);
            if (srcFolder.isPresent()) {
                Folder f = srcFolder.get();
                f.set_Parent(destParent);
                f.set_FolderName(destination.name());
                f.save(RefreshMode.REFRESH);
                return null;
            }

            Id srcParentId = resolveFolderIdOrThrow(principal, os, source.parent());
            ReferentialContainmentRelationship srcRcr = fnClient.findRcr(os, srcParentId, source.name())
                    .orElseThrow(() -> DavException.notFound("Source not found: " + source));
            IndependentObject head = srcRcr.get_Head();
            if (!(head instanceof IndependentlyPersistableObject persistableHead)) {
                throw DavException.conflict("Source object cannot be re-filed: " + source);
            }

            Optional<ReferentialContainmentRelationship> existingDest = fnClient.findRcr(os, destParentId, destination.name());
            UpdatingBatch batch = fnClient.createUpdatingBatch(os, RefreshMode.NO_REFRESH);
            if (existingDest.isPresent()) {
                if (!overwrite) {
                    throw DavException.preconditionFailed("Destination already exists", null);
                }
                existingDest.get().delete();
                batch.add(existingDest.get(), null);
            }

            ReferentialContainmentRelationship newRcr = destParent.file(
                    persistableHead, AutoUniqueName.NOT_AUTO_UNIQUE, destination.name(),
                    DefineSecurityParentage.DEFINE_SECURITY_PARENTAGE
            );
            batch.add(newRcr, null);
            srcRcr.delete();
            batch.add(srcRcr, null);
            if (batch.hasPendingExecute()) {
                batch.updateBatch();
            }

            if (persistableHead instanceof Document doc) {
                try {
                    Document refreshed = Factory.Document.fetchInstance(os, doc.get_Id(), FNClient.documentTitleFilter());
                    refreshed.getProperties().putValue("DocumentTitle", destination.name());
                    refreshed.save(RefreshMode.NO_REFRESH);
                } catch (Exception e) {
                    LOG.debug("Could not update DocumentTitle on rename to {}: {}", destination.name(), e.getMessage());
                }
            }
            return null;
        });
        fnClient.invalidatePath(source, toFileNetPath(source));
        fnClient.invalidatePath(destination, toFileNetPath(destination));
    }

    @Override
    public Map<DavPropertyName, Integer> updateProperties(
            GatewayPrincipal principal,
            DavPath path,
            List<DavPropertyUpdate> updates
    ) {
        requireWritable();
        boolean hasFileNetProp = false;
        for (DavPropertyUpdate u : updates) {
            String ns = u.name().namespaceUri();
            if (FileNetNodeMapper.FILENET_NAMESPACE.equals(ns)
                    || FolderWritePolicy.POLICY_NAMESPACE.equals(ns)) {
                hasFileNetProp = true;
                break;
            }
        }
        if (!hasFileNetProp) {
            Map<DavPropertyName, Integer> results = new LinkedHashMap<>();
            for (DavPropertyUpdate u : updates) {
                if (config.webdav().msWdvmeEnabled() && WIN32_NS.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 200);
                } else {
                    results.put(u.name(), 403);
                }
            }
            return results;
        }
        return fnClient.execute(principal, os -> {
            IndependentObject target = resolveFolderOrDocumentOrThrow(os, path);
            Properties props = target.getProperties();
            Map<DavPropertyName, Integer> results = new LinkedHashMap<>();
            boolean dirty = false;

            for (DavPropertyUpdate u : updates) {
                if (DAV_NS.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 403);
                } else if (config.webdav().msWdvmeEnabled() && WIN32_NS.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 200);
                } else if (!FileNetNodeMapper.FILENET_NAMESPACE.equals(u.name().namespaceUri())
                        && !FolderWritePolicy.POLICY_NAMESPACE.equals(u.name().namespaceUri())) {
                    results.put(u.name(), 403);
                } else {
                    try {
                        Object coerced = coerceFileNetPropertyValue(u);
                        props.putObjectValue(u.name().localName(), coerced);
                        results.put(u.name(), 200);
                        dirty = true;
                    } catch (Exception e) {
                        LOG.warn("Failed updating FileNet property {} on {}: {}", u.name().localName(), path, e.getMessage());
                        results.put(u.name(), 409);
                    }
                }
            }

            if (dirty) {
                if (target instanceof Document doc) {
                    doc.save(RefreshMode.REFRESH);
                } else if (target instanceof Folder folder) {
                    folder.save(RefreshMode.REFRESH);
                }
                fnClient.invalidatePath(path, toFileNetPath(path));
            }
            return results;
        });
    }

    private static Object coerceFileNetPropertyValue(DavPropertyUpdate update) {
        if (update.operation() != DavPropertyUpdate.Operation.SET) {
            return null;
        }
        String value = update.value();
        if (FolderWritePolicy.POLICY_NAMESPACE.equals(update.name().namespaceUri())) {
            String local = update.name().localName();
            if ("allowFiles".equalsIgnoreCase(local) || "allowSubfolders".equalsIgnoreCase(local)) {
                return Boolean.parseBoolean(value);
            }
        }
        return value;
    }

    @Override
    public DavDocument checkout(GatewayPrincipal principal, DavPath documentPath) {
        requireWritable();
        DavDocument updated = fnClient.execute(principal, os ->
                versions.checkout(documentPath, resolveDocumentByPath(principal, os, documentPath)));
        fnClient.invalidatePath(documentPath, toFileNetPath(documentPath));
        fnClient.putCachedNode(principal, documentPath, updated);
        return updated;
    }

    @Override
    public DavDocument updateReservationContent(
            GatewayPrincipal principal,
            DavPath documentPath,
            InputStream content,
            long contentLength,
            String contentType
    ) {
        requireWritable();
        String mime = MimeTypeResolver.resolve(contentType, documentPath.name());
        DavDocument updated = fnClient.execute(principal, os -> versions.updateReservationContent(
                documentPath, resolveDocumentByPath(principal, os, documentPath), content, contentLength, mime
        ));
        fnClient.invalidatePath(documentPath, toFileNetPath(documentPath));
        fnClient.putCachedNode(principal, documentPath, updated);
        return updated;
    }

    @Override
    public DavDocument checkin(GatewayPrincipal principal, DavPath documentPath, boolean majorVersion) {
        requireWritable();
        DavDocument updated = fnClient.execute(principal, os ->
                versions.checkin(documentPath, resolveDocumentByPath(principal, os, documentPath), majorVersion));
        fnClient.invalidatePath(documentPath, toFileNetPath(documentPath));
        fnClient.putCachedNode(principal, documentPath, updated);
        return updated;
    }

    @Override
    public DavDocument uncheckout(GatewayPrincipal principal, DavPath documentPath) {
        requireWritable();
        DavDocument updated = fnClient.execute(principal, os ->
                versions.uncheckout(documentPath, resolveDocumentByPath(principal, os, documentPath)));
        fnClient.invalidatePath(documentPath, toFileNetPath(documentPath));
        fnClient.putCachedNode(principal, documentPath, updated);
        return updated;
    }

    @Override
    public DavDocument promoteVersion(GatewayPrincipal principal, DavPath documentPath) {
        requireWritable();
        DavDocument updated = fnClient.execute(principal, os ->
                versions.promoteVersion(os, documentPath, resolveDocumentByPath(principal, os, documentPath)));
        fnClient.invalidatePath(documentPath, toFileNetPath(documentPath));
        fnClient.putCachedNode(principal, documentPath, updated);
        return updated;
    }

    @Override
    public List<DavVersion> listVersions(GatewayPrincipal principal, DavPath documentPath) {
        return fnClient.execute(principal, os -> versions.listVersions(resolveDocumentByPath(principal, os, documentPath)));
    }

    private Optional<DavNode> resolveNode(GatewayPrincipal principal, ObjectStore os, DavPath path) {
        if (path.isRoot()) {
            return tryFetchFolder(os, path, null).map(f -> {
                fnClient.putCachedFolderId(principal, toFileNetPath(path), f.get_Id());
                return mapper.toCollection(path, f);
            });
        }
        if (looksLikeFileName(path.name()) && fnClient.getCachedFolderId(principal, toFileNetPath(path)).isEmpty()) {
            Optional<Id> parentId = tryResolveFolderId(principal, os, path.parent());
            if (parentId.isPresent()) {
                Optional<Document> doc = findDocumentInFolder(os, parentId.get(), path.name());
                if (doc.isPresent()) {
                    return Optional.of(mapper.toDocument(path, path.name(), doc.get()));
                }
            }
            return tryFetchFolder(os, path, null).map(f -> {
                fnClient.putCachedFolderId(principal, toFileNetPath(path), f.get_Id());
                return mapper.toCollection(path, f);
            });
        }
        Optional<Folder> folder = tryFetchFolder(os, path, null);
        if (folder.isPresent()) {
            fnClient.putCachedFolderId(principal, toFileNetPath(path), folder.get().get_Id());
            return Optional.of(mapper.toCollection(path, folder.get()));
        }
        Optional<Id> parentId = tryResolveFolderId(principal, os, path.parent());
        if (parentId.isEmpty()) {
            return Optional.empty();
        }
        return findDocumentInFolder(os, parentId.get(), path.name())
                .map(doc -> mapper.toDocument(path, path.name(), doc));
    }

    IndependentObject resolveFolderOrDocumentOrThrow(ObjectStore os, DavPath path) {
        Optional<Folder> folder = tryFetchFolder(os, path, null);
        return folder.isPresent() ? folder.get() : resolveDocumentOrThrow(os, path);
    }

    private Document resolveDocumentByPath(GatewayPrincipal principal, ObjectStore os, DavPath path) {
        if (path.isRoot()) {
            throw DavException.methodNotAllowed("Root path is a collection, not a document");
        }
        Id parentId = resolveFolderIdOrThrow(principal, os, path.parent());
        return findDocumentInFolder(os, parentId, path.name())
                .orElseThrow(() -> DavException.notFound("Document not found: " + path));
    }

    private Document resolveDocumentByCacheOrPath(GatewayPrincipal principal, ObjectStore os, DavPath path) {
        // Always resolve via folder + RCR to eliminate cross-pod stale-GUID misdirection after MOVE
        return resolveDocumentByPath(principal, os, path);
    }

    private Document resolveDocumentOrThrow(ObjectStore os, DavPath path) {
        if (path.isRoot()) {
            throw DavException.methodNotAllowed("Root path is a collection, not a document");
        }
        Folder parent = fetchFolderForNavigationOrThrow(os, path.parent());
        return findDocumentInFolder(os, parent.get_Id(), path.name())
                .orElseThrow(() -> DavException.notFound("Document not found: " + path));
    }

    private Optional<Id> tryResolveFolderId(GatewayPrincipal principal, ObjectStore os, DavPath path) {
        String fnPath = toFileNetPath(path);
        Optional<Id> cached = fnClient.getCachedFolderId(principal, fnPath);
        if (cached.isPresent()) {
            return cached;
        }
        Optional<Folder> folder = tryFetchFolder(os, path, FNClient.folderNavigationFilter());
        if (folder.isPresent()) {
            Id id = folder.get().get_Id();
            fnClient.putCachedFolderId(principal, fnPath, id);
            return Optional.of(id);
        }
        return Optional.empty();
    }

    private Id resolveFolderIdOrThrow(GatewayPrincipal principal, ObjectStore os, DavPath path) {
        return tryResolveFolderId(principal, os, path)
                .orElseThrow(() -> DavException.notFound("Collection not found: " + path));
    }

    private Id resolveFolderIdOrConflict(GatewayPrincipal principal, ObjectStore os, DavPath path) {
        return tryResolveFolderId(principal, os, path)
                .orElseThrow(() -> DavException.conflict("Parent collection does not exist: " + path));
    }

    private Folder fetchFolderOrThrow(ObjectStore os, DavPath path) {
        return tryFetchFolder(os, path, null).orElseThrow(() -> DavException.notFound("Collection not found: " + path));
    }

    private Folder fetchFolderForNavigationOrThrow(ObjectStore os, DavPath path) {
        return tryFetchFolder(os, path, FNClient.folderNavigationFilter())
                .orElseThrow(() -> DavException.notFound("Collection not found: " + path));
    }

    private Optional<Folder> tryFetchFolder(ObjectStore os, DavPath path, PropertyFilter filter) {
        try {
            return Optional.of(Factory.Folder.fetchInstance(os, toFileNetPath(path), filter));
        } catch (RuntimeException e) {
            if (FNClient.isNotFound(e)) {
                return Optional.empty();
            }
            throw FNClient.mapFileNetException(e);
        }
    }

    private Optional<Document> findDocumentInFolder(ObjectStore os, Id parentFolderId, String containmentName) {
        return fnClient.findRcr(os, parentFolderId, containmentName)
                .map(ReferentialContainmentRelationship::get_Head)
                .filter(Document.class::isInstance)
                .map(Document.class::cast)
                .map(doc -> Factory.Document.fetchInstance(os, doc.get_Id(), null))
                .map(doc -> mapper.resolveCurrentVersion(os, doc));
    }

    private static boolean looksLikeFileName(String name) {
        if (name == null) {
            return false;
        }
        int dot = name.lastIndexOf('.');
        return dot > 0 && dot < name.length() - 1 && (name.length() - dot - 1) <= 8;
    }

    private String toFileNetPath(DavPath davPath) {
        return fnClient.toFileNetPath(davPath);
    }

    private void requireWritable() {
        fnClient.requireWritable();
    }
}
