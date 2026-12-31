# Quickstart, Installatie & PowerShell Testflows (`nl.ecm.gateway`)

Praktische opstart- en testgids voor ontwikkelaars, beheerders en nieuwe teamleden. Bevat kant-en-klare PowerShell-commando's om de gateway over HTTPS op te starten, slimme mappen met Windows-icoontjes en schrijfregels te testen, en RBAC-rechten via de REST/JSON v1 API te verifiëren.

---

## 1. Eenmalige lokale voorbereiding

### 1.1 Eenmalige installatie via de centrale Dev-CLI
Gebruik de hulpscripts uit `scripts/` (zie ook [TEAM-WORKFLOW.md](TEAM-WORKFLOW.md)):
```powershell
# 1. Alleen ontwikkelaars: plaats Jace.jar en p8cel10n.jar in local-repo/
.\scripts\install-filenet-jars.ps1 -SourceDir "C:\pad\naar\CEClient\lib"

# 2. Maak root .env, filenet.properties en lokale dev HTTPS-certificaten + truststore aan
#    (draai bij voorkeur 1x in Administrator PowerShell voor Windows Explorer WebClient trust)
.\scripts\dev.ps1 init

# 3. Controleer je hele werkplek
.\scripts\dev.ps1 doctor
```

### 1.2 Starten (Hybride of 100% Docker)
```powershell
# Standaard hybride dev-modus (Docker lgtm+collabora + host gateway :8443 & portal :8444)
.\scripts\dev.ps1 up

# Volledige Docker-modus (voor testers/demo — geen Java/Maven nodig)
.\scripts\dev.ps1 up -Mode docker

# Optionele extra Docker profiles (OpenSearch, SonarQube of lokale Postgres)
.\scripts\dev.ps1 up -Profiles search,quality -NoLaunchApps
```
Open **`https://localhost:8444/#dev-help`** voor de interactieve **Dev Hulp & Cheatsheet** met alle URL's, 1-klik **51-tekens `ecm_dav_...` Ghost-token** en Windows WebDAV-reset commando's.

---

## 2. Handmatig starten (2 PowerShell-vensters)

> **Belangrijk in PowerShell:** zet **altijd dubbele aanhalingstekens** om `-D`-properties met een punt (`.`), anders splitst PowerShell ze verkeerd af.

### Terminal 1 — `ecm-gateway-online` (HTTPS `:8443`)

Kies de gewenste backend en authenticatiemodus:

```powershell
cd <pad-naar-fnp8-webdav>

# A) Lokale "speeltuin" op bestandssysteem (./sandbox-data) — snelst om alle icoontjes & mapregels te testen
.\mvnw.cmd -pl ecm-gateway-online quarkus:dev "-Dgateway.backend=filesystem" "-Dgateway.webdav.auth-mode=service-account"

# B) IBM FileNet P8 (T1) met verplichte login via ISVD/FileNet username + wachtwoord (Basic over HTTPS)
.\mvnw.cmd -pl ecm-gateway-online quarkus:dev "-Dgateway.backend=filenet" "-Dgateway.filenet.env=T1" "-Dgateway.webdav.auth-mode=basic-passthrough"

# C) IBM FileNet P8 (T1) met wachtwoordloze Keycloak OIDC JWT-token login (enterprise modus)
.\mvnw.cmd -pl ecm-gateway-online quarkus:dev "-Dgateway.backend=filenet" "-Dgateway.filenet.env=T1" "-Dgateway.webdav.auth-mode=oidc-token" "-Dgateway.filenet.propagate-oidc-token=true"
```

### Terminal 2 — `ecm-admin-portal` (HTTPS `:8444`)
```powershell
cd <pad-naar-fnp8-webdav>
.\mvnw.cmd -pl ecm-admin-portal quarkus:dev
```
Open **`https://localhost:8444/`** in je browser voor de Rollen- & Rechten-cockpit (en haal rechtsboven evt. een `WebDAV-token` op na Keycloak Login).

---

## 3. WebDAV koppelen in Windows (PowerShell `net use` & Verkenner)

### Koppelen als schijfletter `Z:` (aanbevolen voor schone login-tests)
```powershell
# Met verplichte login (vraagt veilig & verborgen om wachtwoord of Keycloak JWT):
net use Z: https://localhost:8443 /user:jdoe * /persistent:no

# Tip: twee verschillende gebruikers tegelijk op 1 Windows-pc testen (omzeilt Windows Fout 1219):
net use Y: https://localhost:8443 /user:jdoe * /persistent:no
net use Z: https://127.0.0.1:8443 /user:p8admin * /persistent:no
```
In **Windows Verkenner** kun je ook direct het UNC-pad openen:
```text
\\localhost@SSL@8443\DavWWWRoot\
```
In **Cyberduck** kies je protocol **`WebDAV (HTTPS)`**, Server **`localhost`**, Poort **`8443`**, Pad **`/`**, "Anoniem inloggen" **uit**.

### Bestaande Windows WebDAV-verbindingen echt schoon verbreken (zonder reboot)
```powershell
# Snelste optie (1 commando voor net use + cmdkey + WebClient):
.\scripts\dev.ps1 dav-reset

# Of handmatig:
# 1. Bekijk en verbreek alle gemapte en onzichtbare UNC-sessies (geen Admin nodig)
net use
net use * /delete /y

# 2. Check eventuele opgeslagen wachtwoorden in Windows Referentiebeheer
cmdkey /list | Select-String "localhost|127.0.0.1"

# 3. Hard reset van interne Windows WebClient (MRxDAV) geheugencache bij Fout 1219 (1x Admin PowerShell)
Restart-Service WebClient -Force
```

### 3.2 Linux WebDAV-verificatie, Chunked Benchmark (55 MiB / 5 MiB) & Linux Tools

Voor Linux-werkplekken, CI-runners, OpenShift-pods of vanaf Windows via een Linux-container is [scripts/test-webdav-linux.sh](../scripts/test-webdav-linux.sh) beschikbaar (puur `bash` + `curl` + `dd` + `sha256sum`):

```bash
# Rechtstreeks op Linux (Ubuntu / RHEL / Alpine / macOS):
export ECM_WEBDAV_TOKEN="ecm_dav_..."   # 51-tekens Ghost-token via https://localhost:8444/#dev-help
chmod +x ./scripts/test-webdav-linux.sh
./scripts/test-webdav-linux.sh \
  --base-url https://localhost:8443 \
  --user jdoe \
  --ca-cert ~/.ecm-gateway-certs/ecm-gateway-dev.cer \
  --size-mb 55 \
  --chunk-mb 5
```

```powershell
# Vanaf Windows 11 in één commando draaien binnen een echte Linux-container (met geverifieerde TLS):
.\scripts\dev.ps1 linux-test -User jdoe -SizeMb 55 -ChunkMb 5
```

**Aanbevolen overige Linux WebDAV CLI- en mount-tools:**
- **`rclone`** *(aanrader voor sync, mirrors & checksums over HTTPS WebDAV)*:
  ```bash
  rclone copy ./groot-55mb.bin :webdav:/Archive \
    --webdav-url https://localhost:8443/ \
    --webdav-vendor other \
    --webdav-user jdoe \
    --webdav-pass "$(rclone obscure "$ECM_WEBDAV_TOKEN")" \
    --ca-cert ~/.ecm-gateway-certs/ecm-gateway-dev.cer
  ```
  *(Voor `/dav/uploads/{user}/{transfer-id}` chunked uploads vanaf Linux gebruik je `scripts/test-webdav-linux.sh` of een Nextcloud-compatibele client.)*
- **`cadaver`** *(interactieve CLI-verkenner voor debugging)*: `cadaver https://localhost:8443/` (`ls`, `mkcol`, `put`, `get`, `lock`, `unlock`, `propget`).
- **`davfs2`** *(Linux kernel filesystem mount)*: `sudo mount -t davfs https://localhost:8443/ /mnt/ecm` (met `jdoe` + `ecm_dav_...` in `/etc/davfs2/secrets`).
- **`gio mount`** *(GNOME / Ubuntu desktop)*: `gio mount davs://jdoe@localhost:8443/`.

---

## 4. PowerShell Testscript — Slimme Mappen, Windows-icoontjes & Schrijfregels

Zodra `Z:` gekoppeld is (of vervang `Z:` door `\\localhost@SSL@8443\DavWWWRoot`), kun je alle slimme map-prefixen direct testen. De gateway stript de `@...`-prefix automatisch uit de uiteindelijke mapnaam, past de schrijfregel toe, en levert een verborgen `desktop.ini` (UTF-16LE) zodat Windows Verkenner direct het juiste icoontje en de Nederlandse tooltip toont.

### Overzicht van slimme map-prefixen en Windows-icoontjes (`shell32.dll`)
- **`@structuur <naam>`** -> Open mappen-icoon (`shell32.dll,4`): alleen submappen toegestaan, geen losse bestanden.
- **`@pdf <naam>`** -> Document-icoon (`shell32.dll,70`): alleen `.pdf`-bestanden toegestaan.
- **`@office <naam>`** -> Office-documenten-icoon (`shell32.dll,126`): alleen `.docx`, `.xlsx`, `.pptx` en `.pdf` toegestaan.
- **`@archief <naam>`** -> Gouden hangslot (`shell32.dll,47`): afgesloten alleen-lezen archiefmap (geen nieuwe bestanden of submappen).
- **`@zaak=<nr> <naam>`** -> Gouden ster (`shell32.dll,43`): tagt de map met `ZaakNummer=<nr>`; elk bestand eronder erft dit zaaknummer automatisch over.
- **`@dossier=<nr> <naam>`** -> Compleet dossier-sjabloon in 1 stap: maakt automatisch 3 submappen aan met elk hun eigen icoontje en schrijfregels (`01-Werkdocumenten` = `@office`, `02-Facturen` = `@pdf`, `03-Definitief` = `@archief`).

*(Alternatieve Windows-veilige notaties werken ook: `[pdf] Facturen` of `pdf__Facturen` — bewust zonder dubbele punt `:` omdat Windows die verbiedt.)*

### 4.1 Mappen met icoontjes en sjablonen aanmaken via PowerShell
```powershell
$root = "Z:\Demo-Slimme-Mappen"
New-Item -ItemType Directory -Path $root -Force | Out-Null

# 1. Structuurmap (open map-icoon — geen losse bestanden toegestaan)
New-Item -ItemType Directory -Path "$root\@structuur Afdelingen" | Out-Null

# 2. PDF-only map (document-icoon — alleen .pdf toegestaan)
New-Item -ItemType Directory -Path "$root\@pdf Facturen" | Out-Null

# 3. Office-map (Office-icoon — alleen .docx/.xlsx/.pptx/.pdf toegestaan)
New-Item -ItemType Directory -Path "$root\@office Werkdocumenten" | Out-Null

# 4. Afgesloten archiefmap (hangslot-icoon — volledig alleen-lezen)
New-Item -ItemType Directory -Path "$root\@archief Archief-2025" | Out-Null

# 5. Zaakmap met automatische metadata-overerving (gouden ster-icoon)
New-Item -ItemType Directory -Path "$root\@zaak=Z-2026-0042 Klant-Jansen" | Out-Null

# 6. Compleet dossier-sjabloon in één commando (maakt direct 01-Werkdocumenten, 02-Facturen en 03-Definitief!)
New-Item -ItemType Directory -Path "$root\@dossier=Z-2026-0099 Bakker-BV" | Out-Null

# Bekijk het resultaat (let op: de @-prefixen zijn automatisch gestript!)
Get-ChildItem $root
Get-ChildItem "$root\Bakker-BV"
```
Open daarna **`Z:\Demo-Slimme-Mappen`** in Windows Verkenner (druk evt. eenmaal op **F5**) om alle verschillende Windows-icoontjes, tooltips en virtuele `_LEESMIJ_MAPREGELS.txt` bestanden live te zien!

### 4.2 Schrijfregels testen (wat wél en níét mag)
```powershell
$root = "Z:\Demo-Slimme-Mappen"

# TOEGESTAAN: een .pdf in de PDF-map -> slaagt
Set-Content -Path "$root\Facturen\factuur-2026-01.pdf" -Value "%PDF-1.4 dummy"

# GEWEIGERD (403): een .txt in de PDF-map -> hoort een fout te geven!
try {
    Set-Content -Path "$root\Facturen\notitie.txt" -Value "mag niet" -ErrorAction Stop
    Write-Host "ONVERWACHT: .txt werd toch toegestaan!" -ForegroundColor Red
} catch {
    Write-Host "CORRECT GEBLOKKEERD (.txt in PDF-map): $($_.Exception.Message)" -ForegroundColor Green
}

# GEWEIGERD (403): los bestand in Structuurmap -> hoort een fout te geven!
try {
    Set-Content -Path "$root\Afdelingen\los.txt" -Value "mag niet" -ErrorAction Stop
    Write-Host "ONVERWACHT: los bestand werd toch toegestaan!" -ForegroundColor Red
} catch {
    Write-Host "CORRECT GEBLOKKEERD (bestand in Structuurmap): $($_.Exception.Message)" -ForegroundColor Green
}

# GEWEIGERD (403): nieuw bestand in Archiefmap (hangslot) -> hoort een fout te geven!
try {
    Set-Content -Path "$root\Archief-2025\wijziging.pdf" -Value "mag niet" -ErrorAction Stop
    Write-Host "ONVERWACHT: schrijven in Archief werd toch toegestaan!" -ForegroundColor Red
} catch {
    Write-Host "CORRECT GEBLOKKEERD (schrijven in Archief-2025): $($_.Exception.Message)" -ForegroundColor Green
}
```

### 4.3 Slimme bestandsnaam-conventies (automatische document-metadata)
```powershell
$zaak = "Z:\Demo-Slimme-Mappen\Klant-Jansen"

# Prefix wordt automatisch gestript; metadata (Vertrouwelijkheid, DocumentStatus, DocumentType, ZaakNummer) wordt opgeslagen
Set-Content -Path "$zaak\@vertrouwelijk Contract-2026.pdf" -Value "%PDF-1.4 vertrouwelijk"
Set-Content -Path "$zaak\@definitief Jaarverslag.docx" -Value "dummy docx"
Set-Content -Path "$zaak\@type=Offerte Prijsopgave.pdf" -Value "%PDF-1.4 offerte"

# Controleer de opgeschoonde bestandsnamen:
Get-ChildItem $zaak
```

---

## 5. PowerShell Testcommando's — REST/JSON v1 API, Rechten (ACL), Mapregels & Health Probes

Met onderstaande PowerShell-snippets test je de REST/JSON v1 API rechtstreeks over HTTPS (`https://localhost:8443/api/v1/*`).

```powershell
$base = "https://localhost:8443"
# In dev-users/hybrid modus kun je testen met X-Wopi-Dev-User (of vervang door Authorization: Bearer <JWT>)
$headers = @{ "X-Wopi-Dev-User" = "elwin" }

# 1. Kubernetes / OpenShift Health & Readiness Probes controleren
Invoke-RestMethod "$base/q/health/live"
Invoke-RestMethod "$base/q/health/ready"

# 2. Gateway info & huidige gebruiker/rollen opvragen
Invoke-RestMethod "$base/api/v1/info" -Headers $headers

# 3. Mapregel + eigen icoontje achteraf instellen op een bestaande map via REST API
$policyBody = @{
    allowFiles        = $true
    allowSubfolders   = $true
    allowedExtensions = @(".pdf")
    reason            = "Alleen goedgekeurde PDF-contracten toegestaan."
} | ConvertTo-Json
Invoke-RestMethod -Method Put -Uri "$base/api/v1/nodes/policy?path=/Demo-Slimme-Mappen/Facturen" `
    -Headers $headers -ContentType "application/json" -Body $policyBody

# 4. RBAC-rechten (ACL) toekennen op een map én doorzetten naar het FileNet ACCE Security-tabblad (syncNative = true)
# Let op: gebruik voor syncNative=true alleen bestaande ISVD/LDAP gebruikers of groepen (bijv. jdoe, p8users, p8admins)
$aclBody = @{
    path              = "/Demo-Slimme-Mappen/Bakker-BV"
    inheritFromParent = $true
    syncNative        = $true
    localAssignments  = @(
        @{ granteeType = "USER";  grantee = "jdoe";    roleId = "reader" },
        @{ granteeType = "GROUP"; grantee = "p8users"; roleId = "editor" }
    )
} | ConvertTo-Json -Depth 4
Invoke-RestMethod -Method Put -Uri "$base/api/v1/acl" `
    -Headers $headers -ContentType "application/json" -Body $aclBody

# 4b. Huidige native FileNet ACL (Security-tabblad) live uitlezen via REST API
Invoke-RestMethod "$base/api/v1/acl?path=/Demo-Slimme-Mappen/Bakker-BV&includeNative=true" -Headers $headers

# 5. Rechten simuleren ("Test als gebruiker...") voor een specifiek pad
$simBody = @{
    path   = "/Demo-Slimme-Mappen/Bakker-BV/02-Facturen"
    userId = "jdoe"
    groups = @("FN_Readers")
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$base/api/v1/acl/simulate" `
    -Headers $headers -ContentType "application/json" -Body $simBody

# 6. Server-side zoeken (zonder client-side PROPFIND-storm)
Invoke-RestMethod "$base/api/v1/search?q=Factuur" -Headers $headers
```

---

## 6. Opruimen na je test
```powershell
# Testmappen opruimen (let op: Archief-2025 is alleen-lezen; verwijder evt. policy eerst of ruim via Admin Portal op)
net use Z: /delete /y
```
