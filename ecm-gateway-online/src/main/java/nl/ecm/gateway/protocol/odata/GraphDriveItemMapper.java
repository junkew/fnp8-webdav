package nl.ecm.gateway.protocol.odata;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import nl.ecm.gateway.core.domain.DavDocument;
import nl.ecm.gateway.core.domain.DavNode;
import nl.ecm.gateway.core.domain.DavPath;
import nl.ecm.gateway.core.domain.DavPropertyName;
import nl.ecm.gateway.core.domain.DavVersion;
import nl.ecm.gateway.core.domain.FolderWritePolicy;
import nl.ecm.gateway.core.port.DavRepository;
import nl.ecm.gateway.core.rbac.EffectivePermissions;
import nl.ecm.gateway.core.state.DepartmentScope;

/**
 * Maps ECM Gateway domain entities ({@link DavNode}, {@link DavVersion}, {@link EffectivePermissions})
 * to OASIS OData v4 / Microsoft Graph {@code drive} and {@code driveItem} JSON payloads and CSDL
 * {@code $metadata} XML.
 */
public final class GraphDriveItemMapper {

    private GraphDriveItemMapper() {
    }

    public static JsonObject toDrive(
            String baseUrl,
            String driveId,
            String displayName,
            String backendName,
            String rootPath
    ) {
        return new JsonObject()
                .put("@odata.context", baseUrl + "/graph/v1.0/$metadata#drives/$entity")
                .put("id", driveId)
                .put("name", displayName)
                .put("driveType", "documentLibrary")
                .put("description", "ECM Gateway (" + backendName + ") root=" + rootPath)
                .put("webUrl", baseUrl + "/graph/v1.0/drives/" + encodeSegment(driveId) + "/root");
    }

    public static JsonObject toDriveFromScope(String baseUrl, DepartmentScope scope, String backendName) {
        return toDrive(baseUrl, scope.scopeId(), scope.label(), backendName, scope.rootPath());
    }

    public static JsonObject toDriveItem(
            String baseUrl,
            String driveId,
            DavPath driveRoot,
            DavNode node,
            Integer childCount,
            ODataQueryOptions opts,
            List<DavVersion> expandedVersions,
            EffectivePermissions expandedPermissions,
            List<JsonObject> expandedChildren
    ) {
        DavPath relative = relativize(driveRoot, node.path());
        String normalizedId = node.path().equals(driveRoot)
                ? "root"
                : DavRepository.normalizeNodeId(node.id());
        if (normalizedId.isEmpty()) {
            normalizedId = relative.value();
        }
        String name = relative.isRoot() ? "root" : node.displayName();

        JsonObject item = new JsonObject()
                .put("id", normalizedId)
                .put("name", name)
                .put("eTag", node.etag())
                .put("cTag", node.etag())
                .put("createdDateTime", formatInstant(node.createdAt()))
                .put("lastModifiedDateTime", formatInstant(node.lastModifiedAt()))
                .put("webUrl", buildItemWebUrl(baseUrl, driveId, relative));

        if (!relative.isRoot()) {
            DavPath parentRel = relative.parent();
            String parentPath = parentRel.isRoot()
                    ? "/drive/root:"
                    : "/drive/root:" + parentRel.value();
            item.put("parentReference", new JsonObject()
                    .put("driveId", driveId)
                    .put("driveType", "documentLibrary")
                    .put("path", parentPath));
        } else {
            item.put("root", new JsonObject());
        }

        if (node instanceof DavDocument doc) {
            item.put("size", doc.contentLength())
                    .put("file", new JsonObject().put("mimeType", doc.contentType()))
                    .put("publication", new JsonObject()
                            .put("level", doc.checkedOut() ? "checkout" : "published")
                            .put("versionId", doc.versionLabel()))
                    .put("@microsoft.graph.downloadUrl",
                            baseUrl + "/graph/v1.0/drives/" + encodeSegment(driveId)
                                    + "/items/" + encodeSegment(normalizedId) + "/content");
        } else {
            JsonObject folderObj = new JsonObject();
            if (childCount != null) {
                folderObj.put("childCount", childCount);
            }
            item.put("size", 0L).put("folder", folderObj);
        }

        if (opts != null && opts.hasExpand("listItem")) {
            item.put("listItem", toListItem(normalizedId, node));
        }
        if (expandedVersions != null) {
            JsonArray arr = new JsonArray();
            for (DavVersion v : expandedVersions) {
                arr.add(toDriveItemVersion(v));
            }
            item.put("versions", arr);
        }
        if (expandedPermissions != null) {
            item.put("permissions", toPermissionsArray(expandedPermissions));
        }
        if (expandedChildren != null) {
            item.put("children", new JsonArray(expandedChildren));
        }

        return applySelect(item, opts);
    }

    public static JsonObject toListItem(String itemId, DavNode node) {
        return new JsonObject()
                .put("id", itemId)
                .put("eTag", node.etag())
                .put("createdDateTime", formatInstant(node.createdAt()))
                .put("lastModifiedDateTime", formatInstant(node.lastModifiedAt()))
                .put("fields", extractFields(node));
    }

    public static JsonObject extractFields(DavNode node) {
        JsonObject fields = new JsonObject()
                .put("Title", node.displayName())
                .put("FileLeafRef", node.displayName())
                .put("FileRef", node.path().value());
        if (node.customProperties() != null) {
            for (Map.Entry<DavPropertyName, String> e : node.customProperties().entrySet()) {
                if (e.getKey() == null || e.getValue() == null) {
                    continue;
                }
                if (FolderWritePolicy.INTERNAL_NAMESPACE.equals(e.getKey().namespaceUri())) {
                    continue;
                }
                fields.put(e.getKey().localName(), e.getValue());
            }
        }
        return fields;
    }

    public static JsonObject toDriveItemVersion(DavVersion version) {
        return new JsonObject()
                .put("id", version.versionLabel())
                .put("size", version.contentLength())
                .put("lastModifiedDateTime", formatInstant(version.createdAt()))
                .put("lastModifiedBy", new JsonObject().put("user", new JsonObject()
                        .put("displayName", version.creator() == null ? "" : version.creator())))
                .put("publication", new JsonObject()
                        .put("level", version.reservation() ? "checkout"
                                : (version.majorVersion() > 0 && version.minorVersion() == 0 ? "published" : "draft"))
                        .put("versionId", version.versionLabel()));
    }

    public static JsonArray toPermissionsArray(EffectivePermissions perms) {
        JsonArray arr = new JsonArray();
        if (perms == null) {
            return arr;
        }
        JsonArray roles = new JsonArray();
        if (perms.allows(nl.ecm.gateway.core.rbac.EcmCapability.ACL_MANAGE, true)) {
            roles.add("owner");
        } else if (perms.allows(nl.ecm.gateway.core.rbac.EcmCapability.DOC_CHECKOUT_CHECKIN, false)) {
            roles.add("write");
        } else if (perms.allows(nl.ecm.gateway.core.rbac.EcmCapability.CONTENT_READ, false)) {
            roles.add("read");
        }
        arr.add(new JsonObject()
                .put("id", "effective")
                .put("roles", roles)
                .put("grantedToV2", new JsonObject()
                        .put("user", new JsonObject().put("id", perms.userId())))
                .put("inheritedFrom", new JsonObject()
                        .put("path", perms.path().value())));
        return arr;
    }

    public static JsonObject collectionEnvelope(
            String odataContext,
            List<JsonObject> items,
            int totalCount,
            boolean includeCount,
            String nextLink,
            String deltaLink
    ) {
        JsonObject out = new JsonObject().put("@odata.context", odataContext);
        if (includeCount) {
            out.put("@odata.count", totalCount);
        }
        if (nextLink != null && !nextLink.isBlank()) {
            out.put("@odata.nextLink", nextLink);
        }
        if (deltaLink != null && !deltaLink.isBlank()) {
            out.put("@odata.deltaLink", deltaLink);
        }
        out.put("value", new JsonArray(items));
        return out;
    }

    public static JsonObject odataError(String code, String message) {
        return new JsonObject().put("error", new JsonObject()
                .put("code", code)
                .put("message", message == null ? "" : message));
    }

    public static String mapGraphErrorCode(int status) {
        return switch (status) {
            case 400 -> "invalidRequest";
            case 401 -> "unauthenticated";
            case 403 -> "accessDenied";
            case 404 -> "itemNotFound";
            case 405 -> "notAllowed";
            case 409 -> "nameAlreadyExists";
            case 412 -> "itemNotModified";
            case 413 -> "quotaLimitReached";
            case 416 -> "invalidRange";
            case 423 -> "resourceLocked";
            case 429 -> "activityLimitReached";
            case 501 -> "notSupported";
            case 503 -> "serviceNotAvailable";
            default -> "generalException";
        };
    }

    public static JsonObject applySelect(JsonObject full, ODataQueryOptions opts) {
        if (opts == null || !opts.hasSelect()) {
            return full;
        }
        Set<String> selectedLower = opts.select().stream()
                .map(s -> s.toLowerCase(Locale.ROOT))
                .collect(java.util.stream.Collectors.toSet());
        JsonObject projected = new JsonObject();
        for (String key : full.fieldNames()) {
            if (key.startsWith("@odata.") || selectedLower.contains(key.toLowerCase(Locale.ROOT))) {
                projected.put(key, full.getValue(key));
            }
        }
        return projected;
    }

    public static String buildCsdlMetadataXml() {
        return """
                <?xml version="1.0" encoding="utf-8"?>
                <edmx:Edmx Version="4.0" xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx">
                  <edmx:DataServices>
                    <Schema Namespace="microsoft.graph" xmlns="http://docs.oasis-open.org/odata/ns/edm">
                      <EntityType Name="drive">
                        <Key><PropertyRef Name="id"/></Key>
                        <Property Name="id" Type="Edm.String" Nullable="false"/>
                        <Property Name="name" Type="Edm.String"/>
                        <Property Name="driveType" Type="Edm.String"/>
                        <Property Name="description" Type="Edm.String"/>
                        <Property Name="webUrl" Type="Edm.String"/>
                        <NavigationProperty Name="root" Type="microsoft.graph.driveItem"/>
                        <NavigationProperty Name="items" Type="Collection(microsoft.graph.driveItem)"/>
                      </EntityType>
                      <EntityType Name="driveItem" HasStream="true">
                        <Key><PropertyRef Name="id"/></Key>
                        <Property Name="id" Type="Edm.String" Nullable="false"/>
                        <Property Name="name" Type="Edm.String"/>
                        <Property Name="eTag" Type="Edm.String"/>
                        <Property Name="cTag" Type="Edm.String"/>
                        <Property Name="size" Type="Edm.Int64"/>
                        <Property Name="createdDateTime" Type="Edm.DateTimeOffset"/>
                        <Property Name="lastModifiedDateTime" Type="Edm.DateTimeOffset"/>
                        <Property Name="webUrl" Type="Edm.String"/>
                        <Property Name="folder" Type="microsoft.graph.folder"/>
                        <Property Name="file" Type="microsoft.graph.file"/>
                        <Property Name="parentReference" Type="microsoft.graph.itemReference"/>
                        <Property Name="publication" Type="microsoft.graph.publicationFacet"/>
                        <NavigationProperty Name="children" Type="Collection(microsoft.graph.driveItem)"/>
                        <NavigationProperty Name="versions" Type="Collection(microsoft.graph.driveItemVersion)"/>
                        <NavigationProperty Name="permissions" Type="Collection(microsoft.graph.permission)"/>
                        <NavigationProperty Name="listItem" Type="microsoft.graph.listItem"/>
                      </EntityType>
                      <EntityType Name="driveItemVersion">
                        <Key><PropertyRef Name="id"/></Key>
                        <Property Name="id" Type="Edm.String" Nullable="false"/>
                        <Property Name="size" Type="Edm.Int64"/>
                        <Property Name="lastModifiedDateTime" Type="Edm.DateTimeOffset"/>
                      </EntityType>
                      <EntityType Name="listItem">
                        <Key><PropertyRef Name="id"/></Key>
                        <Property Name="id" Type="Edm.String" Nullable="false"/>
                        <Property Name="eTag" Type="Edm.String"/>
                        <Property Name="fields" Type="microsoft.graph.fieldValueSet"/>
                      </EntityType>
                      <EntityType Name="permission">
                        <Key><PropertyRef Name="id"/></Key>
                        <Property Name="id" Type="Edm.String" Nullable="false"/>
                        <Property Name="roles" Type="Collection(Edm.String)"/>
                      </EntityType>
                      <ComplexType Name="folder">
                        <Property Name="childCount" Type="Edm.Int32"/>
                      </ComplexType>
                      <ComplexType Name="file">
                        <Property Name="mimeType" Type="Edm.String"/>
                      </ComplexType>
                      <ComplexType Name="itemReference">
                        <Property Name="driveId" Type="Edm.String"/>
                        <Property Name="driveType" Type="Edm.String"/>
                        <Property Name="path" Type="Edm.String"/>
                      </ComplexType>
                      <ComplexType Name="publicationFacet">
                        <Property Name="level" Type="Edm.String"/>
                        <Property Name="versionId" Type="Edm.String"/>
                      </ComplexType>
                      <ComplexType Name="fieldValueSet" OpenType="true"/>
                      <EntityContainer Name="GraphService">
                        <EntitySet Name="drives" EntityType="microsoft.graph.drive"/>
                      </EntityContainer>
                    </Schema>
                  </edmx:DataServices>
                </edmx:Edmx>
                """;
    }

    public static DavPath relativize(DavPath driveRoot, DavPath absolutePath) {
        if (driveRoot == null || driveRoot.isRoot()) {
            return absolutePath;
        }
        if (absolutePath.equals(driveRoot)) {
            return DavPath.ROOT;
        }
        String prefix = driveRoot.value() + "/";
        if (absolutePath.value().startsWith(prefix)) {
            return DavPath.of("/" + absolutePath.value().substring(prefix.length()));
        }
        return absolutePath;
    }

    private static String buildItemWebUrl(String baseUrl, String driveId, DavPath relative) {
        if (relative.isRoot()) {
            return baseUrl + "/graph/v1.0/drives/" + encodeSegment(driveId) + "/root";
        }
        return baseUrl + "/graph/v1.0/drives/" + encodeSegment(driveId) + "/root:" + relative.value() + ":";
    }

    private static String formatInstant(Instant instant) {
        return instant == null ? Instant.EPOCH.toString() : instant.toString();
    }

    public static String encodeSegment(String raw) {
        return URLEncoder.encode(raw == null ? "" : raw, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
