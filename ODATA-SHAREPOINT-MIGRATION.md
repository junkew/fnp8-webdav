# Migratie-Cheatsheet: SharePoint (2013/2016/Online) & OData v4 / Microsoft Graph op ECM Gateway

Deze gids beschrijft het migratiepad voor applicaties, scripts en integraties die van **SharePoint 2013/2016 On-Premise** of **SharePoint Online / Microsoft Graph** overstappen naar de **ECM Gateway (`fnp8-webdav`)** boven op **IBM FileNet P8 5.7 CPE**.

Alle protocollen (WebDAV RFC 4918, REST/JSON `/api/v1/*`, Microsoft Graph `/graph/v1.0/*` en SharePoint Legacy `/_api/web/*`) draaien op exact dezelfde kern (`FilteringDavRepository`, `EffectivePermissionEvaluator`, `LockManager`, `FolderWritePolicy` en FileNet CPE native CBR).

## 1. Architectuurkeuze: WebDAV vs. OData v4 / Microsoft Graph

- **Gebruik WebDAV (`https://<gateway>:8443/...`)** voor Windows Explorer netwerkschijven (`Z:\`), Microsoft Office Desktop (`MS-WDVME`, Safe-Save, `LOCK`/`UNLOCK`) en traditionele bestandsbeheerders.
- **Gebruik Microsoft Graph / OASIS OData v4 (`https://<gateway>:8443/graph/v1.0/...`)** voor moderne webapplicaties, microservices, Graph SDKs, Power Platform en sync-clients (`items/{id}`, `$filter`, `$orderby`, `$select`, `$expand`, `$batch`, `delta`, `createUploadSession`).
- **Gebruik de SharePoint Compatibiliteitsfacade (`https://<gateway>:8443/_api/web/...` of `/sites/{site}/_api/web/...`)** als tijdelijke of permanente migratielaag voor bestaande **SharePoint 2013/2016 On-Premise** (OData v3 `odata=verbose`) en **SharePoint Online** (OData v4) integraties zonder directe client-herschrijving.
- **Gedeelde governance tussen alle protocollen:**
  - Een WebDAV `LOCK` vanuit Windows Explorer of Collabora WOPI blokkeert conflicterende writes via Graph of SharePoint met `423 resourceLocked`.
  - `FolderWritePolicy` (DLP `blockDownload`, `allowedExtensions`, `maxFileSizeMb`) en smart folder prefixes (`@pdf`, `@archief`, `@dossier=...`) gelden identiek op elk endpoint.
  - Keycloak OIDC Bearer JWT-authenticatie wordt direct gepropageerd naar FileNet P8 CPE (`OpenTokenCredentials`).

## 2. Configuratie (`application.properties`)

```properties
gateway.odata.enabled=true
gateway.odata.sharepoint-compat-enabled=true
gateway.odata.default-drive-id=default
gateway.odata.default-drive-name=Documents
gateway.odata.max-page-size=200
gateway.odata.max-upload-session-bytes=536870912
```

- **Multi-pod OpenShift upload sessions:** Wanneer `gateway.state.backend=postgresql` actief is, gebruikt `GraphUploadSessionStore` automatisch de PostgreSQL-tabellen `ecm_upload_sessions` en `ecm_upload_session_chunks` (Flyway `V8__upload_sessions.sql`), zodat resumable chunked uploads volledig stateless over meerdere pods werken zonder sticky sessions of gedeelde PVC.

## 3. Microsoft Graph / OASIS OData v4 Voorbeelden (`/graph/v1.0/*`)

### 3.1 CSDL `$metadata` & Drives opvragen
```bash
# OData v4 schema (voor Power BI, Excel OData Feed, SDK codegen)
curl -sk https://localhost:8443/graph/v1.0/\$metadata

# Beschikbare drives (default ObjectStore + geconfigureerde DepartmentScopes)
curl -sk -H "Authorization: Bearer $TOKEN" \
  "https://localhost:8443/graph/v1.0/drives?\$count=true"
```

### 3.2 Mappen & Bestanden CRUD (Pad- en ID-gebaseerd)
```bash
# Map aanmaken (met conflictBehavior: fail | rename | replace)
curl -sk -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Klanten","folder":{},"@microsoft.graph.conflictBehavior":"rename"}' \
  "https://localhost:8443/graph/v1.0/drives/default/root/children"

# Bestand uploaden op pad
curl -sk -X PUT -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/pdf" \
  --data-binary @contract.pdf \
  "https://localhost:8443/graph/v1.0/drives/default/root:/Klanten/contract.pdf:/content"

# FileNet custom properties bijwerken (listItem/fields)
curl -sk -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"ZaakNummer":"Z-2026-100","Vertrouwelijkheid":"Vertrouwelijk"}' \
  "https://localhost:8443/graph/v1.0/drives/default/root:/Klanten/contract.pdf:/listItem/fields"

# Opvragen op stabiele FileNet GUID met $expand
curl -sk -H "Authorization: Bearer $TOKEN" \
  "https://localhost:8443/graph/v1.0/drives/default/items/<GUID>?\$expand=listItem,versions,permissions"

# OData v4 filter (met automatische FileNet SearchSQL push-down voor startswith/contains/modified/file/folder)
curl -sk -G -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "\$filter=startswith(name,'contract') and file ne null and fields/ZaakNummer eq 'Z-2026-100'" \
  --data-urlencode "\$orderby=lastModifiedDateTime desc" \
  --data-urlencode "\$select=id,name,size,eTag" \
  --data-urlencode "\$top=50" \
  --data-urlencode "\$count=true" \
  "https://localhost:8443/graph/v1.0/drives/default/root:/Klanten:/children"

# Optimistische concurrency met If-Match (412 bij stale ETag)
curl -sk -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -H 'If-Match: "<ETAG>"' \
  -d '{"name":"contract-definitief.pdf"}' \
  "https://localhost:8443/graph/v1.0/drives/default/items/<GUID>"

# Zoeken via FileNet CPE native CBR / SearchSQL
curl -sk -H "Authorization: Bearer $TOKEN" \
  "https://localhost:8443/graph/v1.0/drives/default/root/search(q='jaarverslag')"
```

### 3.3 Resumable Chunked Upload Session (> 4 MB)
```bash
# 1. Start sessie
SESSION_URL=$(curl -sk -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"item":{"mimeType":"application/pdf","@microsoft.graph.conflictBehavior":"replace"}}' \
  "https://localhost:8443/graph/v1.0/drives/default/root:/Klanten/groot.pdf:/createUploadSession" \
  | jq -r .uploadUrl)

# 2. Upload chunks (202 Accepted tot de laatste chunk, daarna 201 Created met driveItem)
curl -sk -X PUT -H "Authorization: Bearer $TOKEN" \
  -H "Content-Range: bytes 0-5242879/10485760" --data-binary @chunk1.bin "$SESSION_URL"
curl -sk -X PUT -H "Authorization: Bearer $TOKEN" \
  -H "Content-Range: bytes 5242880-10485759/10485760" --data-binary @chunk2.bin "$SESSION_URL"
```

### 3.4 OData JSON `$batch` (max. 20 sub-requests incl. `dependsOn`)
```bash
curl -sk -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{
    "requests": [
      {"id":"1","method":"POST","url":"/drives/default/root/children","body":{"name":"BatchDossier","folder":{}}},
      {"id":"2","dependsOn":["1"],"method":"GET","url":"/drives/default/root:/BatchDossier:/children?$count=true"}
    ]
  }' \
  "https://localhost:8443/graph/v1.0/\$batch"
```

### 3.5 Incrementele `delta` Sync
```bash
# Eerste sync levert @odata.deltaLink met cursor-token
curl -sk -H "Authorization: Bearer $TOKEN" \
  "https://localhost:8443/graph/v1.0/drives/default/root/delta"
```

## 4. SharePoint 2013/2016 On-Premise & Online Migratie (`/_api/web/*`)

### 4.1 Content-Negotiation (OData v3 Verbose vs. OData v4)
- Stuur `Accept: application/json;odata=verbose` (standaard in SharePoint 2013/2016 jQuery/CSOM/PowerShell scripts) voor **OData v3 Verbose JSON** (`{"d": ...}` / `{"d": {"results": [...]}}` met `__metadata`).
- Stuur `Accept: application/json` of `application/json;odata=nometadata` (SharePoint 2016+/Online/PnPjs) voor **OData v4 JSON** (`{"value": [...]}`).
- `X-HTTP-Method` tunneling (`MERGE`, `DELETE`, `PUT`) over `POST` wordt volledig ondersteund.

### 4.2 PowerShell Voorbeeld (SharePoint 2013/2016 stijl)
```powershell
$base = "https://localhost:8443"
$headers = @{
    Authorization = "Bearer $env:OIDC_TOKEN"
    Accept        = "application/json;odata=verbose"
}

# 1. ContextInfo digest ophalen (vereist door oudere SharePoint-clients)
$digest = (Invoke-RestMethod -Method POST "$base/_api/contextinfo" -Headers $headers).d.GetContextWebInformation.FormDigestValue
$writeHeaders = $headers + @{ "X-RequestDigest" = $digest; "Content-Type" = "application/json;odata=verbose" }

# 2. Map aanmaken & bestand uploaden
Invoke-RestMethod -Method POST "$base/_api/web/Folders" -Headers $writeHeaders `
    -Body '{"ServerRelativeUrl":"/Dossiers"}'
Invoke-RestMethod -Method POST "$base/_api/web/GetFolderByServerRelativeUrl('/Dossiers')/Files/Add(url='besluit.pdf',overwrite=true)" `
    -Headers ($headers + @{ "X-RequestDigest" = $digest; "Content-Type" = "application/pdf" }) `
    -InFile ".\besluit.pdf"

# 3. Filteren met OData v3 substringof()
Invoke-RestMethod -Method GET "$base/_api/web/GetFolderByServerRelativeUrl('/Dossiers')/Files?`$filter=substringof('besluit',Name)" -Headers $headers

# 4. Metadata bijwerken via X-HTTP-Method: MERGE
Invoke-RestMethod -Method POST "$base/_api/web/GetFileByServerRelativeUrl('/Dossiers/besluit.pdf')/ListItemAllFields" `
    -Headers ($writeHeaders + @{ "X-HTTP-Method" = "MERGE"; "IF-MATCH" = "*" }) `
    -Body '{"ZaakNummer":"Z-2026-042"}'

# 5. Document Library Items opvragen via Lists/GetByTitle('Documents')/Items
Invoke-RestMethod -Method GET "$base/_api/web/Lists/GetByTitle('Documents')/Items?`$filter=FSObjType eq 0&`$expand=File" -Headers $headers
```

### 4.3 SharePoint Online / Site-Prefix URLs
- Zowel root-URLs (`/_api/web/...`) als site-geprefixte URLs (`/sites/juridisch/_api/web/...`) worden ondersteund.
- Moderne SharePoint Online selectors zoals `GetFolderByServerRelativePath(decodedurl='/sites/juridisch/Dossiers')`, `GetFileById('<GUID>')` en `GetFolderById('<GUID>')` worden direct vertaald naar FileNet P8.

## 5. Eigen REST API (`/api/v1/*`) met OData v4 Query-Opties

Ook de gateway-eigen `/api/v1/nodes/children` accepteert nu OData v4 query-parameters naast `offset`/`limit`:
```bash
curl -sk -G -H "Authorization: Bearer $TOKEN" \
  --data-urlencode "path=/Dossiers" \
  --data-urlencode "\$filter=startswith(name,'besluit')" \
  --data-urlencode "\$orderby=name asc" \
  --data-urlencode "\$top=25" \
  --data-urlencode "\$count=true" \
  "https://localhost:8443/api/v1/nodes/children"
```
