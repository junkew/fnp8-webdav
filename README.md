# ECM Gateway (`nl.ecm.gateway`) — WebDAV, WOPI Host & MDTO Bulk Ingest

Enterprise-klaar, multi-module **ECM Gateway**-platform gebouwd op **Java 21 + Quarkus 4.0.1 + Vert.x Web**, opgezet volgens **Hexagonal Architecture (Ports & Adapters)** met pluggable ECM-backends (**IBM FileNet P8 5.7**, een lokale **Filesystem-speeltuin**, **In-Memory** voor snelle tests, en direct uitbreidbaar voor bijv. **OpenText Content Server / Extended ECM**).

Biedt vier complementaire bouwblokken op één gedeelde ECM-kern:
- **WebDAV (RFC 4918 / DeltaV / MS-WDVME)** — direct werken vanuit Windows 11 Verkenner en MS Office (incl. passwordless `oidc-token` ondersteuning).
- **REST/JSON + OpenAPI v1 API (`/api/v1/*`)** — protocol-onafhankelijke JSON-afgeleide voor content, versies, mapregels, configureerbare RBAC-rollen, ACL-simulatie, favorieten en abonnementen.
- **WOPI Host (Collabora Online)** — browser-based co-authoring, visueel mapregels-beheer en Keycloak OIDC / ISVD-koppeling (`/wopi/ui`).
- **Standalone Quarkus + React Admin Portal (`ecm-admin-portal`)** — losstaande compacte rollen- en rechten-cockpit over HTTPS op poort `8444` (nul FileNet/core compile-afhankelijkheid, praat puur over `/api/v1/*`), met dual-backend **AppStateStore** (`filesystem` voor snelle lokale dev én gepoolde HikariCP `postgresql` voor multi-pod MicroShift/OpenShift met 20.000+ gebruikers).
- **MDTO Bulk Ingest Engine (`ecm-gateway-ingest`)** — losstaande 2-fasen archief-ingest voor mappenbomen met gemengde binaire bestanden + `.mdto` sidecar-bestanden (JSON & XML).

---

## Multi-Module Hexagonal Architectuur

```text
fnp8-webdav (ecm-gateway-parent — Maven Multi-Module Reactor)
├── ecm-gateway-core/              Gedeelde Hexagonal kern + ECM-adapters (herbruikbaar door Online én Bulk Ingest)
│   ├── core/config/               GatewayConfig & WopiConfig (fail-safe productie-defaults)
│   ├── core/domain/               DavPath, DavNode/Document/Collection, DavVersion, FolderWritePolicy, GatewayPrincipal
│   ├── core/rbac/                 EcmCapability (23 acties / 5 groepen), RoleDefinition, DefaultRoleCatalog (8 SoD-rollen),
│   │                              AclAssignment, NodeAcl, EffectivePermissionEvaluator
│   ├── core/state/                AppStateStore port + FileSystemAppStateStore (dev) + PostgresAppStateStore (MicroShift 10k+)
│   ├── core/port/                 DavRepository, DavVersionRepository, LockManager, NodeVisibilityPolicy,
│   │                              NodeWritePolicy, NamingConventionRule, MetadataEnricher, DocumentMetadataValidator, NativeAclSyncPort
│   ├── core/service/              RepositoryRegistry (Plain Java), FilteringDavRepository (Decorator), MimeTypeResolver
│   ├── core/convention/           WindowsNameValidator, BuiltInFolder/FileNamingConventionRule,
│   │                              ParentFolderMetadataEnricher, ShortLivedPathAliasCache
│   ├── core/visibility/           OsJunk, HiddenContainer, HiddenPath, FolderAttributeWritePolicy, RootSmartFolderGuide
│   └── backend/                   memory/, filesystem/ (speeltuin + .ecm-folder.json), filenet/ (CPE OpenToken + Native ACL)
├── ecm-gateway-online/            Quarkus 4 + Vert.x WebDAV, REST/JSON v1 & WOPI Host voor interactieve eindgebruikers
│   ├── security/                  SecurityPostureValidator, TransportSecurityFilter, RateLimitAndAbuseFilter,
│   │                              SecurityAlertEmitter, RedirectUrlValidator, WebDavAuthFilter (oidc-token), WebDavRbacEnforcer, oidc/*
│   ├── observability/             GatewayWireTapFilter & ClientDetector (één Loki/OTel audit-pipeline)
│   └── protocol/                  http/, rest/ (/api/v1/* + OpenAPI 3.0.3), webdav/, wopi/
├── ecm-admin-portal/              Apart Quarkus 4 + React 18/TypeScript Admin Portal (poort 8081, praat puur via /api/v1/*)
│   ├── java/nl/ecm/portal/        PortalGatewayProxy (BFF proxy + health, 0 afhankelijkheid op FileNet of core)
│   └── src/main/webui/            Vite + React/TS Cockpit (Compact / 5 Groepen / Alle 23 acties, Rollen-editor, Simulator, Favorieten)
└── ecm-gateway-ingest/            High-Volume 2-fasen Bulk Ingest Engine voor MDTO / Sidecar-bomen
    ├── ingest/sidecar/            SidecarParserRegistry: MdtoJsonSidecarParser + MdtoXmlSidecarParser (uitbreidbaar naar E-ARK)
    ├── ingest/ledger/             JsonFileIngestLedger (herstartbare checkpoint-ledger voor idempotentie)
    ├── ingest/engine/             BulkIngestEngine (Pre-Flight dry-run, Fase 1 mappen top-down, Fase 2 parallel streaming SHA-256)
    └── sample-ingest-data/        3-niveaus voorbeeldset (Gemeente-Archief-2026: .docx/.pdf/.zip/.msi + .mdto JSON & XML)
```

Zie ook de verdiepende documentatie:
- [QUICKSTART-TESTFLOWS.md](QUICKSTART-TESTFLOWS.md) — Stap-voor-stap opstart- & installatie-instructies met kant-en-klare PowerShell-testcommando's voor slimme mappen, Windows-icoontjes, schrijfregels, RBAC-rechten (`ACL`) en WebDAV-sessiebeheer.
- [ISVD-KEYCLOAK-SETUP.md](ISVD-KEYCLOAK-SETUP.md) — IBM ISVD (LDAP) LDIF-groepen ([scripts/isvd/ecm-roles-groups.ldif](scripts/isvd/ecm-roles-groups.ldif)), Keycloak User Federation + `groups` JWT mapper en FileNet ACCE ACL-koppeling.
- [OPENSEARCH-SETUP.md](OPENSEARCH-SETUP.md) — Docker OpenSearch (`:9200`) + OpenSearch Dashboards (`:5601`) met Keycloak OIDC SSO, IBM ISVD rol-mapping en DLS/FLS beveiliging ([docker-compose.opensearch.yml](docker-compose.opensearch.yml)).
- [ecm-gateway-ingest/README.md](ecm-gateway-ingest/README.md) — MDTO sidecar-specificatie, Pre-Flight dry-run, 2-fasen bulk ingest en herstartbaarheid.
- [SECURITY.md](SECURITY.md) — Threat model, security hardening, rate limiting en Grafana/Loki alert-regels.
- [SPRING-BOOT-MIGRATION.md](SPRING-BOOT-MIGRATION.md) — Spring-ready architectuurstatus (`ecm-gateway-core` & `ecm-gateway-ingest` 100% Plain Java), migratieblauwdruk naar Spring Boot 3.4/3.5 + Tomcat, mandagen-inschatting en risicomatrix voor Acceptatie/Productie.
- [TODO.md](TODO.md) — Enterprise roadmap & backlog (o.a. Windows `cfapi` Sync Client, SharePoint SPFx/Intake, OpenText-adapter, 10–30 TB MDTO-opschaling en Kubernetes/OpenShift multi-pod checklist).

### Toegepaste Patterns & Guardrails
- **Framework-agnostische kern (`ecm-gateway-core` = 100% Plain Java):** nul Quarkus-, SmallRye-, CDI- of Vert.x-afhankelijkheden in de kern en ECM-adapters; alle wiring zit geïsoleerd in de dunne compositielaag van `ecm-gateway-online` (`QuarkusCoreBeans`, `QuarkusGatewayConfig`, `QuarkusWopiConfig`).
- **Plugin Registry (`RepositoryRegistry` via constructor-injectie):** nieuwe ECM-adapters (bijv. **OpenText**), zichtbaarheidsregels, naamconventies en metadata-verrijkers pluggen in zonder wijzigingen aan `core`, WebDAV of WOPI.
- **Decorator + Specification Pattern (`FilteringDavRepository`):** past zichtbaarheidsfilters (`/CodeModules`, `IsHiddenContainer=true`, OS-junk), map-schrijfregels (`FolderWritePolicy`), slimme naamconventies en metadata-overerving uniform toe voor WebDAV én WOPI.
- **Checkstyle (`checkstyle.xml`):** `AvoidStarImport`, `UnusedImports` en `RedundantImport` worden automatisch afgedwongen tijdens Maven `validate` op alle modules (**0 wildcard imports `.*`**).
- **Contract & Security Testing:** `RepositoryContractTest`, `WebDavProtocolTest`, `WopiProtocolTest`, `VisibilityAndSecurityTest`, `FolderWritePolicyTest`, `SecurityHardeningTest` en `BulkIngestEngineTest`.

---

## Snel starten

### 0. Vereisten voor de eerste keer bouwen (IBM FileNet JARs & lokale `.env`)
Omdat `Jace.jar` en `p8cel10n.jar` propriëtaire IBM-libraries zijn, staan ze in `.gitignore` (`local-repo/`). Plaats jouw FileNet P8 5.7 client-JARs éénmalig lokaal:
```text
local-repo/com/ibm/filenet/jace/5.7.0/jace-5.7.0.jar
local-repo/com/ibm/filenet/p8cel10n/5.7.0/p8cel10n-5.7.0.jar
```
Kopieer [filenet.properties.example](filenet.properties.example) naar `filenet.properties` en [.env.example](.env.example) naar `.env` (beide staan in `.gitignore`) en vul je eigen FileNet- en Keycloak-gegevens in.

> **Tip (complete lokale IBM FileNet 5.7 teststack):** wil je de volledige backoffice-stack (**MicroShift + PostgreSQL + Keycloak + IBM ISVD LDAP + IBM FileNet 5.7**) lokaal draaien om alle enterprise-flows end-to-end te testen, bekijk dan de publieke referentie-setup [t1mlab-microshift-fncm-setup](https://gitlab.com/t1mlab/t1mlab-microshift-fncm-setup).

*(In Eclipse: gebruik **File → Import → Existing Maven Projects** op deze map zodat alle 4 submodules netjes als projecten worden ingelezen, of druk **Alt+F5 → Maven → Update Project**.)*

### 1. Volledige reactor testen & Checkstyle draaien (offline, zonder FileNet/Docker)
```powershell
.\mvnw.cmd test
```
Draait Checkstyle (`0 violations`) én alle 47 geautomatiseerde tests over `ecm-gateway-core`, `ecm-gateway-online`, `ecm-gateway-ingest` en `ecm-admin-portal`.

### 2. Ondersteunende Docker-stack starten (Grafana/Loki + Collabora Online)
```powershell
docker compose up -d
```
- **Grafana / Loki UI:** `http://localhost:3000` (`admin` / `admin` → *Explore* → *Loki*)
- **Collabora Online (CODE):** `http://localhost:9980`

### 3. Quarkus Online Gateway live starten — HTTPS-only (`ecm-gateway-online`, poort `8443`)
Ook in `%dev` draait de gateway **strikt over HTTPS** (`quarkus.http.insecure-requests=disabled`, `gateway.security.require-https=true`; plain HTTP op `:8080` wordt geweigerd).

Genereer en vertrouw het lokale dev-certificaat éénmalig in Windows (zodat Chrome, Edge en Windows Verkenner WebClient `https://localhost:8443` en `:8444` zonder waarschuwing vertrouwen):
```powershell
.\scripts\setup-dev-https.ps1 -TrustInWindows
```

> **Let op (PowerShell):** zet in PowerShell **altijd dubbele aanhalingstekens** om `-D`-properties met een punt (`.`), anders splitst PowerShell het argument op de punt en geeft Maven een `Unknown lifecycle phase` fout.

```powershell
# Tegen FileNet P8 5.7 (T1) — standaard
.\mvnw.cmd -pl ecm-gateway-online -am quarkus:dev

# Of 100% lokaal in de "speeltuin" op plat bestandssysteem (./sandbox-data, mét versies & .ecm-folder.json!)
.\mvnw.cmd -pl ecm-gateway-online -am quarkus:dev "-Dgateway.backend=filesystem"

# Of volledig in-memory
.\mvnw.cmd -pl ecm-gateway-online -am quarkus:dev "-Dgateway.backend=memory"

# Ander FileNet-profiel kiezen
.\mvnw.cmd -pl ecm-gateway-online -am quarkus:dev "-Dgateway.filenet.env=A1"
```
- **WebDAV endpoint (HTTPS):** `https://localhost:8443/` (Windows Verkenner: `\\localhost@SSL@8443\DavWWWRoot\`, of `net use Z: https://localhost:8443`)
- **REST/JSON + OpenAPI v1:** `https://localhost:8443/api/v1/openapi.json` en `https://localhost:8443/api/v1/info`
- **Collabora Online (WOPI) & Mapregels UI:** `https://localhost:8443/wopi/ui`
- **Quarkus Dev UI:** `https://localhost:8443/q/dev-ui`

### 3b. Standalone React + Quarkus Admin Portal starten — HTTPS-only (`ecm-admin-portal`, poort `8444`)
In een tweede PowerShell-terminal (terwijl `ecm-gateway-online` op `https://localhost:8443` draait):
```powershell
.\mvnw.cmd -pl ecm-admin-portal quarkus:dev
```
Open vervolgens **`https://localhost:8444/`** voor de compacte Rollen- & Rechten-cockpit (weergaven *Compact* / *5 Groepen* / *Alle 23 acties*, live Rollen-editor met ISVD/AD-groepen & DLP download-quota, *"Test rechten als..."* simulator, instant server-side zoekbalk, en Favorieten/Abonnementen).

**App State Store schakelen (`filesystem` lokaal vs `postgresql` in MicroShift):**
```powershell
# Standaard (lokaal op schijf in ./sandbox-state — nul database nodig)
"-Dgateway.state.backend=filesystem"

# MicroShift PostgreSQL (voor 10.000+ gebruikers; maakt schema automatisch aan)
"-Dgateway.state.backend=postgresql" "-Dgateway.state.postgres.jdbc-url=jdbc:postgresql://postgres.example.internal:5432/ecmgateway" "-Dgateway.state.postgres.username=..." "-Dgateway.state.postgres.password=..."
```

**Passwordless OIDC Token Auth (nul wachtwoorden in de gateway):**
- Zet `"-Dgateway.webdav.auth-mode=oidc-token"` om alleen cryptografisch geverifieerde Keycloak Bearer JWT's of OIDC-sessiecookies toe te staan (incl. scoped JWT in het Windows WebDAV-wachtwoordveld).
- `FileNetExecutionBridge` propageert geverifieerde OIDC JWT's automatisch via IBM FileNet P8 5.7 `OpenTokenCredentials` naar `cpe-oidc` (`gateway.filenet.propagate-oidc-token=true`, optioneel `gateway.filenet.oidc-uri` en `gateway.filenet.oidc-token-header`).
- Zet `"-Dgateway.rbac.enforce=true"` om capability-handhaving (o.a. *Zien* vs *Inzien* vs *Bewerken* en Separation of Duties) live op WebDAV en REST/JSON af te dwingen.

### 4. MDTO Bulk Ingest voorbeeldset draaien (`ecm-gateway-ingest`)
```powershell
# Alleen Pre-Flight dry-run op de 3-niveaus testset (schrijft niets weg)
.\mvnw.cmd -pl ecm-gateway-ingest compile exec:java "-Dexec.mainClass=nl.ecm.gateway.ingest.cli.BulkIngestMain" "-Dexec.args=--dry-run"

# 2-fasen Bulk Ingest direct naar ./sandbox-data (daarna direct zichtbaar in Verkenner & /wopi/ui!)
.\mvnw.cmd -pl ecm-gateway-ingest compile exec:java "-Dexec.mainClass=nl.ecm.gateway.ingest.cli.BulkIngestMain"
```

---

## Mapregels, Slimme Naamconventies & Metadata-overerving

### Folder-schrijfregels (`FolderWritePolicy` + `.ecm-folder.json` + `/wopi/ui`)
Elke map kan eigen schrijfregels dragen via FileNet folder-properties, `.ecm-folder.json` (in de speeltuin), WebDAV `PROPPATCH` of de knop **`⚙ Mapregels`** in `/wopi/ui`:
- `allowFiles` (`true`/`false`), `allowSubfolders` (`true`/`false`), `allowedExtensions` (bijv. `.pdf, .docx`) en `reason`.
- Omdat Windows Verkenner bij WebDAV `403 Forbidden` de HTTP-fouttekst negeert en altijd *"Toegang geweigerd"* toont, synthetiseert de gateway in beperkte en zaak-mappen automatisch een **sprekend alleen-lezen `_INFO_*.txt`-bestand** (`_INFO_Alleen_lezen_archief.txt`, `_INFO_Alleen_submappen_geen_bestanden.txt`, `_INFO_Alleen_PDF_toegestaan.txt`, `_INFO_Alleen_Office_en_PDF.txt` of `_INFO_Zaak_<nr>.txt`). Omdat Windows Verkenner de eerste bestandsnaam direct in de hover-tooltip van de map toont (`Bestanden: _INFO_...`), ziet de gebruiker de mapregel meteen zonder de map te openen!
- Daarnaast synthetiseert `WindowsDesktopIniPolicy` voor getypeerde/beperkte mappen een verborgen **`desktop.ini`** (`UTF-16LE` met BOM, `Z:Win32FileAttributes=00000026`, en `00000011` op de map) met een eigen ingebouwd Windows `shell32.dll`-icoon per maptype (hangslot voor `@archief`, gouden ster voor `@zaak=...`, structuur-/documenten-icoon voor `@structuur`/`@pdf`/`@office`, en optioneel aanpasbaar via `iconResource` in `.ecm-folder.json`).
- In `/` staat automatisch het alleen-lezen spiekbriefje **`_LEESMIJ_SLIMME_MAPPEN.txt`** voor eindgebruikers.

### Windows-veilige naamconventies (geen dubbele punt `:` toegestaan)
`WindowsNameValidator` bewaakt dat alle map- en bestandsnamen 100% geldig zijn in Windows Verkenner (verboden: `\ / : * ? " < > |`, afsluitende punt/spatie, gereserveerde Windows-namen). Bij aanmaken of hernoemen (incl. 12s alias-cache zodat Verkenner geen `404`-popup toont; druk daarna 1× op `F5`):

**Map-conventies (voor folders — ook `[...]` toegestaan):**
- `@structuur <naam>` — bv. `@structuur Klantdossiers` → `Klantdossiers` (alleen submappen, geen losse bestanden)
- `@pdf <naam>` — bv. `@pdf Facturen` → `Facturen` (alleen `.pdf`-bestanden)
- `@office <naam>` — bv. `@office Werkdocumenten` → `Werkdocumenten` (alleen `.docx`, `.xlsx`, `.pptx`, `.pdf`)
- `@archief <naam>` — bv. `@archief 2025` → `2025` (afgesloten alleen-lezen archiefmap)
- `@zaak=<nr> <naam>` — bv. `@zaak=Z-2026-0042 Janssen` → `Janssen` (`ZaakNummer` erft automatisch over op documenten)
- `@dossier=<nr> <naam>` — bv. `@dossier=Z-2026-0050 Bakker` → maakt in één stap `Bakker` + 3 vooringestelde submappen (`01-Werkdocumenten` `@office`, `02-Facturen` `@pdf`, `03-Definitief` `@archief`) met overgeërfd `ZaakNummer` en eigen Windows-mapiconen

**Bestand-conventies (voor documenten — ook `[...]` toegestaan):**
- `@vertrouwelijk` / `@intern` / `@openbaar` — bv. `@vertrouwelijk Contract.pdf` → `Contract.pdf` (`Vertrouwelijkheid=Vertrouwelijk`)
- `@definitief` / `@concept` — bv. `@definitief Rapport.pdf` → `Rapport.pdf` (`DocumentStatus=Definitief`)
- `@type=<soort> <bestand>` — bv. `@type=Factuur 2026-001.pdf` → `2026-001.pdf` (`DocumentType=Factuur`)
- `@zaak=<nr> <bestand>` — bv. `@zaak=Z-2026-0099 Bijlage.pdf` → `Bijlage.pdf` (`ZaakNummer=Z-2026-0099`)

---

## Versiestrategieën & Cross-Protocol Locking

- **WebDAV (`gateway.versioning.policy`):**
  - `MINOR_ON_PUT` *(standaard)*: elke `PUT` (`Ctrl+S` in MS Word) checkt direct een Minor-versie in (`5.1`, `5.2`, …) zonder open `Reservation` bij crash; netjes afsluiten (`UNLOCK`) promoveert de laatste Minor naar Major (`6.0`). Read-only open/close laat het ECM ongemoeid.
  - `LOCK_BASED`: `LOCK` = Checkout (`Reservation`), `PUT` = update Reservation, `UNLOCK` = Checkin (of `uncheckout` als er geen `PUT` was).
  - `AUTO_VERSION`: elke `PUT` checkt direct een Major-versie in.
- **WOPI / Collabora Online (`wopi.minor-checkpoint-interval-seconds=300`):**
  - Co-authoring (2+ gebruikers parallel) deelt één WOPI-lock; AutoSaves binnen 5 min overschrijven de `Reservation`, na ≥ 5 min volgt een Minor-checkpoint, en bij `UNLOCK` checkt de server als Major in met alle contributors in Loki.
- **Cross-protocol lock-isolatie (MS Word ↔ Collabora):** gedeeld via `LockManager` (`423 Locked` op WebDAV, `409 Conflict` / read-only op WOPI).

---

## Windows 11, MS Office & SharePoint Online praktijk-fixes

- **`<D:creationdate>` afgerond op hele seconden (`ChronoUnit.SECONDS`):** voorkomt dat Windows WebClient (`davclnt.dll`) NTFS-nanoseconden afwijst met *"De opgegeven map is geen geldige map"*.
- **Deterministische fallback-ETags op `/`:** voorkomt wisselende ETags bij herhaalde `PROPFIND`s in de speeltuin-backend.
- **`If-None-Match` → `304 Not Modified`** in `GetHandler` & `HeadHandler` (voorkomt dat MS Word in *Beveiligde weergave* blijft hangen na *Bewerken inschakelen*).
- **`quarkus.http.limits.max-body-size=500M`** met gestreamde disk-uploads (voorkomt `413 Payload Too Large` bij grote PDF's/PPTX'en).
- **`MsDavExtEnvelopeUnwrapper`** pakt Windows 11 `multipart/MSDAVEXTPrefixEncoded`-enveloppen automatisch uit naar pure bestandsbytes.
- **`MimeTypeResolver`** corrigeert MS Words `text/xml`-header op `.docx`/`.xlsx`/`.pptx`/`.pdf`.
- **`Z:Win32*` `PROPPATCH`** (`200 OK`), dubbele punthaken (`<<token>>`), tagged-list `If`-headers en locale-onafhankelijke FileNet `E_OBJECT_NOT_FOUND`-detectie.
- **Bestanden slepen vanuit SharePoint Online:** klik in SharePoint Online éénmalig op *Synchroniseren* of *Snelkoppeling toevoegen aan Mijn bestanden* (OneDrive) en sleep daarna rechtstreeks vanuit Verkenner naar `\\localhost@8080\DavWWWRoot\`.
- **MS Word Opslaan als op HTTP WebDAV:** gebruik `http://localhost:8080/<map>/...` of `net use Z: http://localhost:8080` i.p.v. `\\localhost@8080\DavWWWRoot\...`.
