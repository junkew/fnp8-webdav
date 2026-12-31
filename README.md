# ECM Gateway (`nl.ecm.gateway`) — WebDAV, OData/Graph, WOPI Host & MDTO Bulk Ingest

Enterprise-klaar, multi-module **ECM Gateway**-platform gebouwd op **Java 21 + Quarkus 4.0.2.1 + Vert.x Web**, opgezet volgens **Hexagonal Architecture (Ports & Adapters)** met pluggable ECM-backends (**IBM FileNet P8 5.7**, een lokale **Filesystem-speeltuin**, **In-Memory** voor snelle tests, en direct uitbreidbaar voor bijv. **OpenText Content Server / Extended ECM**).

Biedt vijf complementaire bouwblokken op één framework-agnostische ECM-kern:
- **WebDAV (RFC 4918 / DeltaV / MS-WDVME / Chunked Uploads)** — direct werken vanuit Windows 11 Verkenner en MS Office met wachtwoordloze `oidc-token` authenticatie, korte herroepbare 51-tekens **ECM Ghost/Phantom WebDAV-tokens (`ecm_dav_...`)** en Nextcloud-stijl `/dav/uploads/{user}/{transfer-id}` chunked uploads.
- **REST/JSON v1 + OASIS OData v4 / MS Graph & SharePoint Compat** — `/api/v1/*` (OpenAPI 3.0.3), Microsoft Graph Files (`/graph/v1.0/*`) en SharePoint 2013/2016/Online compatibiliteitslaag (`/_api/web/*`).
- **WOPI Host (Collabora Online)** — browser-based co-authoring, visueel mapregels-beheer en Keycloak OIDC / ISVD-koppeling (`/wopi/ui`).
- **Standalone Quarkus + React Admin Portal (`ecm-admin-portal`)** — losstaande rollen-, rechten- en **Dev Hulp & Cheatsheet**-cockpit over HTTPS op poort `8444` (nul FileNet/core compile-afhankelijkheid, praat puur over `/api/v1/*`), met dual-backend **AppStateStore** (`filesystem` voor snelle lokale dev én gepoolde HikariCP `postgresql` voor multi-pod OpenShift).
- **MDTO Bulk Ingest Engine (`ecm-gateway-ingest`)** — losstaande 2-fasen archief-ingest voor mappenbomen met gemengde binaire bestanden + `.mdto` sidecar-bestanden (JSON & XML).

---

## Multi-Module Hexagonal Architectuur

```text
fnp8-webdav (ecm-gateway-parent — Maven Multi-Module Reactor)
├── ecm-gateway-core/              100% Plain Java 21 kern + ECM-adapters (herbruikbaar voor Quarkus én Spring Boot)
│   ├── core/config/               GatewayConfig & WopiConfig (fail-safe productie-defaults)
│   ├── core/domain/               DavPath, DavNode/Document/Collection, DavVersion, FolderWritePolicy, GatewayPrincipal
│   ├── core/rbac/                 EcmCapability (23 acties / 5 groepen), RoleDefinition, DefaultRoleCatalog (8 SoD-rollen)
│   ├── core/state/                AppStateStore port + FileSystemAppStateStore (dev) + PostgresAppStateStore (multi-pod)
│   ├── core/upload/               ChunkedUploadStore port + FileSystemChunkedUploadStore (/dav/uploads staging)
│   ├── core/port/                 DavRepository, DavVersionRepository, LockManager, Visibility/Write/Naming/Validation ports
│   ├── core/service/              RepositoryRegistry, FilteringDavRepository (Decorator), MimeTypeResolver
│   └── backend/                   memory/, filesystem/ (speeltuin), filenet/ (FNClient, CPE OpenToken, Native ACL & CBR)
├── ecm-gateway-online/            Quarkus 4 + Vert.x WebDAV, REST/JSON v1, OData/Graph, SharePoint & WOPI Host (:8443)
├── ecm-admin-portal/              Apart Quarkus 4 + React 18/TypeScript Admin Portal & Dev Hulp (:8444)
├── ecm-gateway-ingest/            High-Volume 2-fasen Bulk Ingest Engine voor MDTO / Sidecar-bomen
├── scripts/                       Centrale Dev-CLI (dev.ps1), TLS/CA setup, OpenSearch setup & FileNet JAR installer
├── deploy/                        Modulaire Docker Compose includes + OpenShift/MicroShift Kustomize manifests
├── ide/eclipse/                   Gecommitbare Eclipse .launch configuraties (FileNet, Speeltuin, Admin Portal, Debug)
└── docs/                          Team-workflow, Quickstart, ISVD/Keycloak, OpenSearch, OData, Spring Boot & Roadmap
```

### Verdiepende documentatie (`docs/`)
- [docs/TEAM-WORKFLOW.md](docs/TEAM-WORKFLOW.md) — **Start hier voor collega's:** 5-minuten onboarding (1-klik Docker voor testers vs. Hybride + Eclipse voor ontwikkelaars), image-overdracht en dagelijkse team-werkwijze.
- [docs/QUICKSTART-TESTFLOWS.md](docs/QUICKSTART-TESTFLOWS.md) — Uitgebreide PowerShell-testflows voor slimme mappen, Windows-icoontjes, schrijfregels, RBAC-rechten en WebDAV-sessiebeheer.
- [docs/ISVD-KEYCLOAK-SETUP.md](docs/ISVD-KEYCLOAK-SETUP.md) — IBM ISVD (LDAP) LDIF-groepen ([scripts/isvd/ecm-roles-groups.ldif](scripts/isvd/ecm-roles-groups.ldif)), Keycloak User Federation + `groups` JWT mapper en FileNet ACCE ACL-koppeling.
- [docs/OPENSEARCH-SETUP.md](docs/OPENSEARCH-SETUP.md) — Docker OpenSearch (`:9200`) + Dashboards (`:5601`) met Keycloak OIDC SSO en native FileNet CPE CBR (`--profile search`).
- [docs/ODATA-SHAREPOINT-MIGRATION.md](docs/ODATA-SHAREPOINT-MIGRATION.md) — OASIS OData v4 / Microsoft Graph (`/graph/v1.0/*`) en SharePoint 2013/2016/Online (`/_api/web/*`) migratiegids.
- [docs/SPRING-BOOT-MIGRATION.md](docs/SPRING-BOOT-MIGRATION.md) — Spring-ready architectuurstatus (`ecm-gateway-core` & `ecm-gateway-ingest` 100% Plain Java) en migratieblauwdruk naar Spring Boot 3.4/3.5.
- [deploy/openshift/README.md](deploy/openshift/README.md) — OpenShift & MicroShift Kustomize manifests (`base/`, `dev-microshift`, `prod-openshift`).
- [ecm-gateway-ingest/README.md](ecm-gateway-ingest/README.md) — MDTO sidecar-specificatie, Pre-Flight dry-run en 2-fasen bulk ingest.
- [SECURITY.md](SECURITY.md) — Threat model, security hardening, rate limiting en Grafana/Loki alert-regels.
- [docs/TODO.md](docs/TODO.md) — Enterprise roadmap & backlog.

---

## Snel starten (`scripts/dev.ps1`)

> **Tip (complete lokale IBM FileNet 5.7 teststack):** wil je de volledige backoffice-stack (**MicroShift + PostgreSQL + Keycloak + IBM ISVD LDAP + IBM FileNet 5.7**) onafhankelijk lokaal draaien, bekijk dan de publieke referentie-setup [t1mlab-microshift-fncm-setup](https://gitlab.com/t1mlab/t1mlab-microshift-fncm-setup).

### 1. Eenmalige voorbereiding
```powershell
# A) Ontwikkelaars: installeer je eigen IBM FileNet P8 5.7 client-JARs in local-repo/ (gitignored)
.\scripts\install-filenet-jars.ps1 -SourceDir "C:\pad\naar\CEClient\lib"

# B) Werkplek initialiseren (root .env, filenet.properties, dev TLS-certificaat + gecombineerde truststore)
#    Draai bij voorkeur 1x in Administrator PowerShell zodat Windows Explorer https://localhost:8443 vertrouwt
.\scripts\dev.ps1 init

# C) Controleer je hele werkplek in 3 seconden
.\scripts\dev.ps1 doctor
```
*(Testers zonder Java/Maven/`Jace.jar` slaan stap A over en laden direct een image-bundel via `.\scripts\dev.ps1 import-images`; zie [docs/TEAM-WORKFLOW.md](docs/TEAM-WORKFLOW.md).)*

### 2. Dagelijks opstarten (Hybride of 100% Docker)
```powershell
# Hybride dev-modus (aanbevolen voor ontwikkelaars): Docker lgtm+collabora + host gateway (:8443) & portal (:8444)
.\scripts\dev.ps1 up

# Volledige Docker-modus (voor testers/demo — geen Java of Node.js op de host nodig)
.\scripts\dev.ps1 up -Mode docker

# 100% lokale speeltuin op ./sandbox-data (zonder FileNet/MicroShift)
.\scripts\dev.ps1 up -Backend filesystem

# Optionele Docker profiles aanzetten (OpenSearch, SonarQube of lokale PostgreSQL 16)
.\scripts\dev.ps1 up -Profiles search,quality -NoLaunchApps
.\scripts\dev.ps1 up -UsePostgres
```

### 3. Belangrijkste URL's & Dev Hulp
- **Admin Portal & Dev Hulp / Cheatsheet:** `https://localhost:8444/#dev-help` *(alle URL's, 1-klik 51-tekens `ecm_dav_...` Ghost-token en Windows WebDAV-reset)*
- **WebDAV HTTPS endpoint:** `https://localhost:8443/` *(Windows Verkenner: `\\localhost@SSL@8443\DavWWWRoot\` of `net use Z: https://localhost:8443 /user:jdoe * /persistent:no`)*
- **WOPI / Collabora & Mapregels UI:** `https://localhost:8443/wopi/ui`
- **REST v1 / OpenAPI / OData / SharePoint:** `https://localhost:8443/api/v1/openapi.json`, `/graph/v1.0/drives/default/root/children`, `/_api/web/GetFolderByServerRelativeUrl('/')/Files`
- **Grafana / Loki logs:** `http://localhost:3000` (`admin` / `admin` -> *Explore* -> *Loki*)
- **Collabora Online (CODE):** `http://localhost:9980`

### 4. Testen, kwaliteitscheck & Windows WebDAV opschonen
```powershell
# Volledige quality gate (React build + Checkstyle + alle tests + JaCoCo + SpotBugs + CycloneDX SBOM)
.\scripts\dev.ps1 verify

# Snelle offline testrun (Checkstyle + unit/integratietests)
.\scripts\dev.ps1 verify -Quick

# Windows Explorer WebDAV-verbindingen & cache schoon verwijderen
.\scripts\dev.ps1 dav-reset
```

### 5. MDTO Bulk Ingest voorbeeldset (`ecm-gateway-ingest`)
```powershell
# Pre-Flight dry-run op de 3-niveaus testset (schrijft niets weg)
.\mvnw.cmd -pl ecm-gateway-ingest compile exec:java "-Dexec.mainClass=nl.ecm.gateway.ingest.cli.BulkIngestMain" "-Dexec.args=--dry-run"

# 2-fasen Bulk Ingest direct naar ./sandbox-data
.\mvnw.cmd -pl ecm-gateway-ingest compile exec:java "-Dexec.mainClass=nl.ecm.gateway.ingest.cli.BulkIngestMain"
```

---

## Slimme Mappen, Versiestrategieën & Praktijk-fixes

### Windows-veilige naamconventies & mapregels
- **Map-conventies:** `@structuur <naam>` (alleen submappen), `@pdf <naam>` (alleen `.pdf`), `@office <naam>` (Office + PDF), `@archief <naam>` (alleen-lezen met hangslot-icoon), `@zaak=<nr> <naam>` (erft `ZaakNummer` over) en `@dossier=<nr> <naam>` (maakt in 1 stap 3 submappen met eigen Windows `desktop.ini` iconen en `_INFO_*.txt` tooltips).
- **Bestand-conventies:** `@vertrouwelijk` / `@intern` / `@openbaar`, `@definitief` / `@concept`, `@type=<soort>` en `@zaak=<nr>`.
- **Versiestrategieën (`gateway.versioning.policy`):** `MINOR_ON_PUT` *(standaard)*, `LOCK_BASED` en `AUTO_VERSION`, met cross-protocol lock-isolatie tussen MS Office (WebDAV) en Collabora Online (WOPI).
- **Windows 11 / MS Office praktijk-fixes:** 51-tekens herroepbare `ecm_dav_...` Ghost/Phantom WebDAV-tokens voor Windows Mini-Redirector (`MRxDAV`), afgeronde `<D:creationdate>`, `If-None-Match` -> `304`, gestreamde chunked uploads tot 5 GB (`/dav/uploads`), `MsDavExtEnvelopeUnwrapper`, `MimeTypeResolver` en `Z:Win32*` `PROPPATCH`.
