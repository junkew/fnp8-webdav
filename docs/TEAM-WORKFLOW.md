# Team Workflow & Collega-overdracht (`fnp8-webdav`)

Praktische start- en werkafspraken voor ontwikkelaars, architecten en testers op **Windows 11**. Deze gids beschrijft zowel de **1-klik Docker-modus** (zonder Java/Maven/Jace.jar) als de **hybride ontwikkelaar-modus** (Docker-infra + IDE/Maven op de host).

---

## 1. Architectuur op de werkplek (Hybride opzet)

We houden drie lagen strikt gescheiden zodat het lokaal licht blijft en 1-op-1 aansluit op OpenShift:

- **MicroShift (vaste ECM-backoffice):** draait onafhankelijk als IBM FileNet P8 5.7, Keycloak (OIDC), IBM ISVD (LDAP) en PostgreSQL. We passen MicroShift niet aan voor de gateway (alleen LDAP-groepen en Keycloak-clients).
- **Docker Compose (`docker-compose.yml` met profielen):**
  - Standaard (`docker compose up -d`): alleen **Grafana/Loki (`:3000`)** + **Collabora Online (`:9980`)**, alle poorten gebonden op `127.0.0.1`.
  - `--profile app`: gecontaineriseerde **ECM Gateway (`:8443`)** + **Admin Portal (`:8444`)**.
  - `--profile search`: **OpenSearch (`:9200`)** + **Dashboards (`:5601`)** voor native FileNet CPE CBR.
  - `--profile quality`: **SonarQube Community (`:9000`)** — staat standaard uit om ~1,5 GB RAM te besparen.
  - `--profile db`: lokale **PostgreSQL 16 (`:5432`)** voor multi-pod state/locks/tokens tests zonder MicroShift te raken.
- **Host Windows 11 (alleen voor actieve ontwikkelaars):** `ecm-gateway-online` en `ecm-admin-portal` draaien in `quarkus:dev` (via `scripts/dev.ps1` of Eclipse) voor snelle live-reload en breakpoints.

---

## 2. Onboarding in 5 minuten — Kies jouw profiel

### Profiel A: Tester / Architect (1-klik Docker — nul Java, Node.js of `Jace.jar` nodig)
Vereist alleen **Git** en **Docker Desktop** op Windows 11.

1. **Repo clonen en eenmalig initialiseren** (liefst in Administrator PowerShell zodat Windows Explorer `https://localhost:8443` direct vertrouwt):
   ```powershell
   .\scripts\dev.ps1 init
   ```
2. **Voorgebouwde images inladen** (ontvangen van een ontwikkelaar, geen `Jace.jar` nodig):
   ```powershell
   .\scripts\dev.ps1 import-images -Archive "dist-images/ecm-gateway-images.tar.gz"
   ```
   *(Of, als je wel toegang hebt tot een interne container registry: `docker pull` en tag als `:local`.)*
3. **Configuratie kiezen in root `.env`:**
   - **Zonder MicroShift (speeltuin):** zet `_DEV_GATEWAY_BACKEND=filesystem` en `_DEV_GATEWAY_WEBDAV_AUTH_MODE=service-account`.
   - **Met MicroShift (FileNet + Keycloak):** vul `_DEV_WOPI_OIDC_*` in root `.env` en jouw CPE-gegevens in `filenet.properties`, draai daarna één keer `.\scripts\setup-dev-https.ps1` zodat de MicroShift CA-keten en IP-mapping automatisch in de Docker-truststore komen.
4. **Starten:**
   ```powershell
   .\scripts\dev.ps1 up -Mode docker
   ```
5. **Open de Dev Hulp & Cheatsheet pagina:** `https://localhost:8444/#dev-help`

### Profiel B: Java / React Ontwikkelaar (Hybride + Eclipse)
Vereist **JDK 21**, **Docker Desktop**, **Git** (en optioneel **Node.js 22** voor directe React UI-aanpassingen).

1. **IBM FileNet P8 5.7 client-JARs eenmalig installeren:**
   ```powershell
   .\scripts\install-filenet-jars.ps1 -SourceDir "C:\pad\naar\CEClient\lib"
   ```
2. **Werkplek initialiseren (root `.env`, `filenet.properties`, TLS keystore + gecombineerde dev-truststore):**
   ```powershell
   .\scripts\dev.ps1 init
   ```
   Vul daarna je Keycloak OIDC-gegevens in root `.env` en je FileNet-omgeving in `filenet.properties`, en draai nog één keer `.\scripts\setup-dev-https.ps1` zodat de MicroShift CA-keten in de dev-truststore staat.
3. **Gezondheidscheck draaien:**
   ```powershell
   .\scripts\dev.ps1 doctor
   ```
4. **Dagelijkse start (Docker infra + host Quarkus dev):**
   ```powershell
   .\scripts\dev.ps1 up
   # Of met lokale PostgreSQL-state:
   .\scripts\dev.ps1 up -UsePostgres
   # Of alleen speeltuin zonder FileNet:
   .\scripts\dev.ps1 up -Backend filesystem
   ```

---

## 3. Werken in Eclipse

- Importeer de map als **File -> Import -> Existing Maven Projects** (alle 4 modules worden automatisch herkend).
- Gebruik de meegeleverde launch-configuraties in `ide/eclipse/` (direct zichtbaar onder **Run -> Run Configurations**):
  - `ECM Gateway Online (Dev - FileNet).launch` — start `:8443` met de gecombineerde dev-truststore en debug-poort `5005`.
  - `ECM Gateway Online (Dev - Filesystem Speeltuin).launch` — start `:8443` op `./sandbox-data`.
  - `ECM Admin Portal (Dev).launch` — start `:8444` met debug-poort `5006`.
  - `Attach Remote Debug - Gateway (5005).launch` — koppel de Eclipse debugger aan een via `.\scripts\dev.ps1 up -DebugPorts` gestarte gateway.
- **Let op bij wijzigingen in `ecm-gateway-core`:** Quarkus hot-reload pakt wijzigingen in `ecm-gateway-core` niet automatisch op. `.\scripts\dev.ps1 up` detecteert dit zelf en bouwt `core` automatisch opnieuw; vanuit Eclipse draai je eerst `.\mvnw.cmd -pl ecm-gateway-core install -DskipTests`.

---

## 4. Dev Hulp & Cheatsheet Pagina (`https://localhost:8444/#dev-help`)

In het **Admin Portal** zit het tabblad **Dev Hulp & Cheatsheet** (`https://localhost:8444/#dev-help`) met:

- **Alle lokale ontwikkel-URL's** op één plek (WebDAV, Windows UNC, WOPI UI, REST v1, OpenAPI, OData/MS Graph, SharePoint compat, Quarkus Dev UI, Grafana/Loki, Collabora, OpenSearch, SonarQube).
- **1-klik ECM Ghost / Phantom WebDAV-token (`ecm_dav_...`):** haalt het korte, herroepbare 51-tekens WebDAV-token op dat wél past in Windows 11 Verkenner en `net use` (plus knop om al je eigen WebDAV-tokens direct in te trekken en inklapbare weergave van het ruwe Keycloak Bearer JWT voor REST/OData-scripts).
- **Windows WebDAV-reset cheatsheet** (`.\scripts\dev.ps1 dav-reset`, `net use * /delete /y`, `cmdkey`, `Restart-Service WebClient -Force`) en PowerShell-testvoorbeelden met kopieerknoppen.

---

## 5. Images overdragen aan collega's (zonder `Jace.jar`)

- **Offline bundel (`.tar.gz` via Teams / netwerkshare):**
  ```powershell
  # Bouwt beide multi-stage images en exporteert naar dist-images/ecm-gateway-images.tar.gz
  .\scripts\dev.ps1 export-images
  ```
- **Via interne container registry (Harbor / OpenShift / ACR):**
  ```powershell
  .\scripts\dev.ps1 push-images -Registry registry.example.internal/ecm -Tag 0.1.0
  ```

---

## 6. Dagelijkse team-werkwijze & kwaliteitsregels

- **Eén bron van waarheid:** alle lokale omgevingsvariabelen staan uitsluitend in de **root `.env`** (géén `ecm-gateway-online/.env` of `.env.opensearch` meer aanmaken).
- **Voorkom container-drift:** na updates in `docker-compose.yml` of `deploy/compose/opensearch.yml` direct `.\scripts\dev.ps1 restart` draaien.
- **Vóór elke commit/push:**
  1. Draai `.\scripts\dev.ps1 verify` (React build + Checkstyle + tests + JaCoCo + SpotBugs + CycloneDX SBOM — moet 0 fouten geven).
  2. Gebruik **nooit** Markdown pipe-tables (`| --- |`) in `.md`-bestanden (breekt Eclipse Mylyn WikiText en wordt door CI geblokkeerd).
  3. Commit nooit `.env`, `filenet.properties`, `local-repo/`, `dist-images/`, certificaten of interne lab-hostnames.
