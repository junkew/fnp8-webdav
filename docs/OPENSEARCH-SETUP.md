# OpenSearch + Keycloak OIDC + IBM ISVD Setup (Docker)

Kant-en-klare Docker-setup om **OpenSearch (`:9200` HTTPS)** en **OpenSearch Dashboards (`:5601` HTTPS)** lokaal te draaien met **Keycloak OIDC SSO** en jouw bestaande **IBM ISVD LDAP-groepen** (`FN_Readers`, `FN_Editors`, `GRP_PlatformAdmins`, `GRP_KCC_Frontoffice`, `GRP_Compliance`, `p8admins`, `p8users`).

Inclusief vooraf geconfigureerde **Document-Level Security (DLS)** en **Field-Level Security (FLS)** in [roles.yml](../deploy/opensearch/security/roles.yml) zodat `viewer_meta` (`GRP_KCC_Frontoffice`) wel metadata kan zoeken maar nooit de geëxtraheerde documenttekst (`content_text`) te zien krijgt.

---

## 1. Eenmalig: Keycloak OIDC client `opensearch-dashboards` aanmaken

Open je Keycloak Admin Console (in dezelfde realm waar je IBM ISVD LDAP User Federation al draait):

1. Ga naar **Clients -> Create client**:
   - **Client type:** `OpenID Connect`
   - **Client ID:** `opensearch-dashboards`
   - **Client authentication:** `ON` (Confidential)
   - **Standard flow:** `ON`
2. Vul bij **Access settings** in:
   - **Root URL:** `https://localhost:5601`
   - **Valid redirect URIs:** `https://localhost:5601/auth/openid/login`
   - **Valid post logout redirect URIs:** `https://localhost:5601/*`
   - **Web origins:** `https://localhost:5601`
3. Kopieer onder het tabblad **Credentials** de **Client Secret**.
4. Voeg de IBM ISVD-groepen toe aan het JWT-token onder **Client scopes -> `opensearch-dashboards-dedicated` -> Add mapper -> By configuration -> Group Membership**:
   - **Name:** `groups`
   - **Token Claim Name:** `groups`
   - **Add to ID token:** `ON`
   - **Add to access token:** `ON`
   - **Add to userinfo:** `ON`

---

## 2. Certificaten, Keycloak CA-trust en OpenSearch-variabelen in root `.env` genereren

Draai het hulpscript één keer (leest je Keycloak-issuer automatisch uit je root `.env`, haalt automatisch het TLS-certificaat van je Keycloak-server op, lost het IP op voor Docker `extra_hosts`, en zet alle PKCS#8 PEM-certificaten veilig buiten de git-repo in `%USERPROFILE%\.ecm-gateway-certs\opensearch`):

```powershell
.\scripts\setup-opensearch.ps1 -ClientSecret "<PLAK_KEYCLOAK_CLIENT_SECRET>" -TrustInWindows
```

*(Optioneel kun je `-KeycloakIssuer "https://keycloak.example.internal/realms/master"` expliciet meegeven als je `.env` niet gevuld is.)*

---

## 3. OpenSearch + Dashboards starten (`--profile search`)

OpenSearch is via Docker Compose `include:` (`deploy/compose/opensearch.yml`) opgenomen in de centrale `docker-compose.yml` en leest alle waarden direct uit de root `.env`:

```powershell
docker compose --profile search up -d
# Of via de centrale Dev-CLI:
.\scripts\dev.ps1 up -Profiles search -NoLaunchApps
```

Controleer of de eenmalige security-initialisatie (`securityadmin.sh`) geslaagd is:
```powershell
docker logs ecm-opensearch-security-init
```
Je hoort te zien:
```text
OpenSearch Security (Keycloak OIDC + IBM ISVD roles) applied successfully.
```

---

## 4. Live testen (Keycloak SSO + IBM ISVD rollen)

1. Open **`https://localhost:5601`** in je browser.
2. Je wordt automatisch doorgestuurd naar **Keycloak** -> log in met bijv. `jdoe` (lid van `FN_Readers` / `FN_Editors`) of `p8admin` (lid van `p8admins` / `GRP_PlatformAdmins`).
3. Controleer in OpenSearch Dashboards rechtsboven op het gebruikersicoon -> **View roles and identities**:
   - **Backend roles** toont direct jouw IBM ISVD-groepen uit Keycloak (`FN_Readers`, `FN_Editors`, `p8admins`, ...).
   - **Roles** toont de gemapte ECM-rollen (`ecm_search_reader`, `ecm_meta_viewer`, `ecm_compliance`, of `all_access`).

### Snelle REST API check (PowerShell)
```powershell
# Haal admin-wachtwoord uit je root .env en check cluster health
$pw = (Get-Content .env | Select-String '^OPENSEARCH_ADMIN_PASSWORD=(.+)$').Matches.Groups[1].Value
$b64 = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("admin:$pw"))
Invoke-RestMethod "https://localhost:9200/_cluster/health" -Headers @{ Authorization = "Basic $b64" }

# Test ook met een echt Keycloak Bearer JWT-token (bijv. via Admin Portal -> Dev Hulp -> ruwe Bearer JWT):
Invoke-RestMethod "https://localhost:9200/_plugins/_security/authinfo" -Headers @{ Authorization = "Bearer <KEYCLOAK_JWT>" }
```

---

## 5. Stoppen of configuratie opnieuw toepassen

- **Stoppen:**
  ```powershell
  docker compose --profile search down
  ```
- **Na wijzigingen in `roles.yml` of `roles_mapping.yml` opnieuw toepassen:**
  ```powershell
  docker compose --profile search up opensearch-security-init
  ```

---

## 6. Koppeling met IBM FileNet P8 5.7 Native OpenSearch CBR (`Jace.jar` + ACCE)

De gateway indexeert bewust géén documentcontent zelf in OpenSearch: alle content-extractie en CBR-indexering gebeurt rechtstreeks door **IBM FileNet CPE 5.6 / 5.7** (500+ formaten via Oracle Outside In) in `fncm_*` indices (geautoriseerd via rol `fncm_cpe_cbr` in [roles.yml](../deploy/opensearch/security/roles.yml)).

Alle 4 ACCE-stappen zijn volledig geautomatiseerd via `Jace.jar` in `FileNetCbrOpenSearchSetup` (bereikbaar voor `platform_admin`):

1. **Netwerkcheck (MicroShift/OpenShift CPE -> lokale Docker OpenSearch):**
   - Zorg dat CPE op poort `9200` bij je Docker-host kan komen (bijv. via het VMware/bridge host-IP `<DOCKER_HOST_IP>:9200` en een Windows Firewall regel voor TCP `9200`).
2. **Huidige CBR-status opvragen:**
   ```powershell
   Invoke-RestMethod "https://localhost:8443/api/v1/search/filenet/cbr-status" `
     -Headers @{ Authorization = "Basic $b64Admin" } | ConvertTo-Json -Depth 5
   ```
3. **Volledige FileNet CBR-inrichting uitvoeren (idempotent):**
   Maakt/koppelt automatisch:
   - Domain `CmElasticSearchCluster` (HTTPS, Basic auth, dev TLS opties — productie eist altijd echte CA-validatie)
   - ObjectStore `CmElasticSearchIndexArea` (`ES_IA`)
   - ObjectStore `TextSearchEnabled = true` + taal-analyzers (`dutch`, `english`, `simple` — ingesteld **vóór** de eerste indexering conform IBM best practice)
   - `IsCBREnabled = true` op class `Document` en property `DocumentTitle` + start een initieel `IndexJob` voor bestaande documenten
   ```powershell
   $body = @{
     clusterDisplayName = "OpenSearch-Cluster"
     clusterNodes = @("<DOCKER_HOST_IP>:9200")
     indexAreaName = "ES_IA"
     principal = "admin"
     credential = $opensearchPw
     sslEnabled = $true
     validateServerCertificate = $false
     validateCertificateHost = $false
     shards = 1
     replicas = 0
     analyzers = @("dutch", "english", "simple")
     enableDocumentClass = $true
     enableFolderClass = $false
     submitInitialIndexJob = $true
   } | ConvertTo-Json

   Invoke-RestMethod -Method Post "https://localhost:8443/api/v1/search/filenet/setup-cbr" `
     -Headers @{ Authorization = "Basic $b64Admin" } `
     -ContentType "application/json" -Body $body | ConvertTo-Json -Depth 5
   ```
4. **Native FileNet `CONTAINS(d.*, '...')` zoekopdrachten inschakelen in de gateway:**
   Zet `gateway.filenet.cbr-enabled=true` (of omgevingsvariabele `GATEWAY_FILENET_CBR_ENABLED=true`) als je wilt dat `FileNetSearchAdapter` rechtstreeks via FileNet CBR zoekt (handig wanneer OpenSearch-indexering volledig aan CPE wordt overgelaten).
5. **Verificatie in ACCE & OpenSearch:**
   - **ACCE:** *Domain -> Global Configuration -> Administration -> Elasticsearch Clusters*, *ObjectStore -> Administrative -> Index Areas -> ES_IA*, en *ObjectStore -> Sweep Management -> Queue Sweeps -> Elasticsearch Indexing Queue Sweep*.
   - **OpenSearch:** `https://localhost:9200/_cat/indices/fncm_*?v` toont de door CPE aangemaakte `fncm_*` indexen.
