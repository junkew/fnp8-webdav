# fnp8-webdav — Quarkus 4 + Vert.x WebDAV & WOPI Gateway op IBM FileNet P8 5.7

Lokaal testbare, gelaagde **WebDAV (RFC 4918 / DeltaV / MS-WDVME)** én **WOPI Host (Collabora Online)** gateway op basis van **Quarkus 4.0.1 + Vert.x Web** met **IBM FileNet P8 5.7 (`Jace.jar`)** als backend, **Keycloak OIDC + IBM ISVD** beveiliging, **FileNet Content Services GraphQL** ACCE-validatie en **Grafana Loki** wire-tap logging.

---

## Architectuur (1 project, strikt gescheiden lagen)

1. **`nl.fnp8.webdav.audit` & `security`** — `WebDavWireTapFilter` (logt alle WebDAV- en WOPI-verkeer, client-detectie, headers, XML-bodies, timings en lock-sessies gestructureerd naar Grafana Loki via OTLP; maskeert `Authorization`, `Cookie` en `access_token`) en `WebDavAuthFilter` (`service-account` of `basic-passthrough`).
2. **`nl.fnp8.webdav.http`** — `VertxRouterRegistrar` (dispatcht blokkerende `Jace.jar`-calls naar Java 21 Virtual Threads, streamt grote `PUT`-uploads tot 500 MB via tijdelijke bestanden en houdt `/q/*` en `/wopi/*` vrij van WebDAV-handlers) + `WebDavMethodRegistry` (automatische CDI-discovery van 16 RFC-handlers).
3. **`nl.fnp8.webdav.protocol`** — RFC 4918 Class 1 + Class 2 (`OPTIONS`, `HEAD`, `GET` incl. `Range` & `If-None-Match` → `304`, `PUT`, `MKCOL`, `DELETE`, `COPY`, `MOVE`, `PROPFIND`, `PROPPATCH`, `LOCK`, `UNLOCK`), MS-WDVME (`MS-Author-Via: DAV`, `X-MSDAVEXTLockTimeout`, `multipart/MSDAVEXTPrefixEncoded`, Win32 timestamps), FileNet custom properties (`xmlns:fn="urn:filenet:p8:props"`), en RFC 3253 DeltaV (`REPORT DAV:version-tree`, `CHECKOUT`, `CHECKIN`, `UNCHECKOUT`).
4. **`nl.fnp8.webdav.wopi` (strikt gescheiden WOPI Host-module)** —
   - WOPI Host REST API: `GET /wopi/files/:fileId` (`CheckFileInfo`), `GET /wopi/files/:fileId/contents` (`GetFile`), `POST /wopi/files/:fileId/contents` (`PutFile`), `POST /wopi/files/:fileId` (`LOCK`, `GET_LOCK`, `REFRESH_LOCK`, `UNLOCK`, `UNLOCK_AND_RELOCK`).
   - `WopiDiscoveryClient` (haalt automatisch `/hosting/discovery` op bij Collabora Online en normaliseert de editor-URL).
   - `WopiSessionCoordinator` (gedeelde **cross-protocol lock-laag** met WebDAV + **5-minuten Reservation-throttling** + contributor-tracking voor multi-user co-authoring).
   - `WopiOidcService` + `WopiIdentityResolver` + `WopiTokenService` (Keycloak OIDC Authorization Code flow, JWKS RSA-handtekeningverificatie, RBAC op Keycloak-rollen / IBM ISVD-groepen en kortlopende HMAC-SHA256 WOPI `access_token`s).
   - `FileNetGraphQlValidator` (`GET /wopi/graphql/validate?path=...`) voor ACCE-metadata en per-gebruiker ACL-checks via FileNet Content Services GraphQL.
   - `WopiUiPage` (`GET /wopi/ui` en `GET /wopi/edit/:fileId`) — ingebouwde browser-launcher voor Collabora Online met persona-/Keycloak-status en lock-indicatie.
5. **`nl.fnp8.webdav.spi` & `backend`** — `DavRepository` + `DavVersionRepository` (incl. `promoteVersion` en `updateReservationContent`) met twee adapters:
   - `FileNetDavRepository` (FileNet P8 5.7 via `Jace.jar`, multi-env `Z1..P2`, `readOnly` prod-guard, `CurrentVersion`-resolutie op Dynamic RCR's).
   - `InMemoryDavRepository` (snelle offline protocoltests zonder FileNet).

---

## Snel starten

### 0. Vereisten voor de eerste keer bouwen (IBM FileNet JARs & lokale `.env`)
Omdat `Jace.jar` en `p8cel10n.jar` propriëtaire IBM-libraries zijn, staan ze in `.gitignore` (`local-repo/`). Plaats jouw FileNet P8 5.7 client-JARs éénmalig lokaal:
```text
local-repo/com/ibm/filenet/jace/5.7.0/jace-5.7.0.jar
local-repo/com/ibm/filenet/p8cel10n/5.7.0/p8cel10n-5.7.0.jar
```
Kopieer daarnaast [filenet.properties.example](filenet.properties.example) naar `filenet.properties` en [.env.example](.env.example) naar `.env` (beide staan in `.gitignore`) en vul je eigen FileNet- en Keycloak-gegevens in.

### 1. Geautomatiseerde tests draaien (16 `@QuarkusTest` tests — offline, zonder FileNet/Docker)
```powershell
.\mvnw.cmd test
```
Bevat volledige protocolsuites voor zowel **WebDAV** (`WebDavProtocolTest`, 12 tests) als **WOPI / RBAC / cross-protocol locking** (`WopiProtocolTest`, 4 tests).

### 2. Ondersteunende Docker-stack starten (Grafana/Loki + Collabora Online)
We gebruiken een persistente [docker-compose.yml](docker-compose.yml) (Quarkus LGTM Dev Service is bewust uitgeschakeld zodat Loki-logs Quarkus Live Reload overleven):
```powershell
docker compose up -d
```
- **Grafana / Loki UI:** `http://localhost:3000` (`admin` / `admin` → *Explore* → *Loki*)
- **Collabora Online (CODE):** `http://localhost:9980` (`aliasgroup1=http://host.docker.internal:8080,http://localhost:8080`, plain HTTP met `--o:ssl.enable=false --o:ssl.termination=false`)

Zie [Docker-containers & benodigde componenten](#docker-containers--benodigde-componenten) hieronder voor volledige details over wat er in elke container nodig is (Collabora fonts/dictionaries/TLS/WebSockets, LGTM, reverse proxy en het containeriseren van `fnp8-webdav` zelf).

### 3. Quarkus Gateway live starten tegen FileNet `T1`
`fnp8-webdav` laadt automatisch `./filenet.properties` (of `~/eclipse-workspace/FNP8Util/filenet.properties`) plus `.env` en bindt op `0.0.0.0:8080` (`%dev.quarkus.http.host=0.0.0.0`) zodat zowel Windows (`localhost:8080`) als de Collabora-container (`host.docker.internal:8080`) de server bereiken:
```powershell
.\mvnw.cmd quarkus:dev
```
- **WebDAV endpoint:** `http://localhost:8080/`
- **Collabora Online (WOPI) Launcher:** `http://localhost:8080/wopi/ui`
- **Quarkus Dev UI:** `http://localhost:8080/q/dev-ui`
- **In-memory backend:** `.\mvnw.cmd quarkus:dev -Dwebdav.backend=memory`
- **Ander FileNet-profiel:** `.\mvnw.cmd quarkus:dev -Dwebdav.filenet.env=A1`
- **WebDAV Basic-Auth passthrough:** `.\mvnw.cmd quarkus:dev -Dwebdav.auth-mode=basic-passthrough`

---

## Versiestrategieën & Cross-Protocol Locking

### WebDAV (`webdav.versioning-policy` in `application.properties`)
- **`MINOR_ON_PUT` (standaard):**
  - Elke `PUT` (`Ctrl+S` in MS Word) voert een atomaire `checkout → upload → checkin(MINOR_VERSION)` uit (`5.0 → 5.1 → 5.2`). Bij een crash van Word blijft er **geen** open FileNet `Reservation` achter.
  - Bij opnieuw openen resolvet `FileNetDavRepository.resolveCurrentVersion(...)` automatisch `CurrentVersion` (ook al wijst een FileNet Dynamic RCR `Head` standaard naar de laatste Released Major-versie).
  - Netjes afsluiten (`UNLOCK` na minstens één `PUT`) promoveert de laatste Minor-versie via `Document.promoteVersion()` naar een **Major-versie** (`6.0`).
  - Alleen lezen en sluiten (`LOCK → GET → UNLOCK` zonder `PUT`) laat FileNet volledig ongemoeid.
- **`LOCK_BASED`:** `LOCK` = Checkout (`Reservation`), `PUT` = update Reservation, `UNLOCK` = Checkin (of `uncheckout` als er geen `PUT` was).
- **`AUTO_VERSION`:** Elke `PUT` checkt direct een Major-versie in.

### WOPI / Collabora Online (`wopi.minor-checkpoint-interval-seconds=300`)
- **Co-authoring (2+ gebruikers parallel):** Collabora voegt bewerkingen realtime samen onder één gedeelde WOPI-lock.
- **5-minuten Reservation-buffer:** tussentijdse AutoSaves binnen 300 seconden overschrijven de FileNet `Reservation` zonder versiespam; na ≥ 300s wordt een Minor-checkpoint ingecheckt; bij `UNLOCK` (laatste gebruiker sluit document) checkt de server in als **Major-versie** en logt alle contributors naar Loki (`WOPI SESSION CLOSED path=... saves=... contributors=[...] finalVersion=...`).
- **Cross-protocol lock-isolatie (MS Word ↔ Collabora):** WebDAV en WOPI delen dezelfde `LockManager`. Een actief Collabora-document blokkeert MS Word met `423 Locked`; een actief MS Word-document opent in Collabora als read-only en weigert WOPI `LOCK`/`PutFile` met `409 Conflict` (`X-WOPI-Lock: webdav:...`).

---

## Security: Keycloak OIDC (MicroShift) + IBM ISVD + GraphQL

Geconfigureerd in [application.properties](src/main/resources/application.properties) + lokale `.env` (zie [.env.example](.env.example)):
- **`wopi.auth-mode`:**
  - `hybrid` *(aanrader in dev via `.env`)*: ondersteunt echte **Keycloak OIDC-login** (`/wopi/oidc/login` → `/wopi/oidc/callback` → `/wopi/oidc/logout`) met cryptografische **JWKS RSA-handtekeningcontrole**, én behoudt lokale dev-persona's (`elwin`, `collega`, `lezer`) zolang je niet via Keycloak bent ingelogd.
  - `oidc`: dwingt Keycloak-login af (redirect browser automatisch naar Keycloak).
  - `dev-users`: alleen lokale testpersona's (standaard zonder `.env` en onder `%test`).
- **Keycloak Client-instellingen (bijv. `https://keycloak.example.local`, realm `master`):**
  - Client ID: `fnp8-gateway` (`OpenID Connect`, Client authentication = **ON**, Standard flow = **ON**)
  - Valid redirect URI: `http://localhost:8080/wopi/oidc/callback`
  - Valid post logout redirect URI: `http://localhost:8080/wopi/ui`
  - Web origins: `http://localhost:8080`
  - Secret in `.env`: `_DEV_WOPI_OIDC_CLIENT_SECRET=<client-secret>` (nooit committen!).
- **RBAC op rollen & ISVD-groepen:** `wopi.editor-roles=fnp8-editor,admin` bepaalt `UserCanWrite=true` in Collabora; overige geauthenticeerde gebruikers openen alleen-lezen.
- **SSO-tip i.c.m. FileNet ACCE (`https://filenet.example.local/acce/`):** Als ACCE dezelfde Keycloak-realm gebruikt, log dan bij voorkeur in met een LDAP/ISVD-gebruiker (en ken die eventueel de rol `fnp8-editor` toe) in plaats van de lokale Keycloak `admin`; anders stuurt Keycloak SSO je als `admin` naar ACCE en weigert FileNet die sessie. Uitloggen via `/wopi/oidc/logout` reset de SSO-sessie direct.

---

## Docker-containers & benodigde componenten

De volledige stack bestaat uit **Collabora Online (CODE)** en **Grafana OTEL-LGTM** (uit [docker-compose.yml](docker-compose.yml)), plus optioneel de gecontaineriseerde **`fnp8-webdav` Quarkus-gateway** en een **HTTPS reverse proxy** (Caddy / Traefik / Nginx).

### 1. Collabora Online (`collabora/code:latest`)
Collabora Online draait als zelfstandige WOPI-client op poort `9980` en rendert Office-documenten (`.docx`, `.xlsx`, `.pptx`, `.odt`, `.pdf`) server-side naar de browser via WebSockets.

| Onderdeel | Configuratie / Vereiste | Waarom nodig |
|---|---|---|
| **Base image & resources** | `collabora/code:latest` (min. **2 vCPU**, **2 GB RAM** aanbevolen voor gelijktijdige co-authoring) | LibreOfficeKit start per document een geïsoleerd kit-proces |
| **WOPI Host allowlist** | `aliasgroup1=http://host.docker.internal:8080,http://localhost:8080` (prod: `https://webdav.example.com:443`) | Collabora weigert standaard elk WOPI-verzoek van onbekende hosts |
| **TLS-modus (`extra_params`)** | Dev: `--o:ssl.enable=false --o:ssl.termination=false`<br>Prod achter reverse proxy: `--o:ssl.enable=false --o:ssl.termination=true` | Bepaalt of Collabora `http://` of `https://` / `wss://` URL's genereert in `/hosting/discovery` |
| **Iframe-beveiliging** | `--o:net.frame_ancestors=http://localhost:8080` (prod: `https://webdav.example.com`) | Beperkt via `Content-Security-Policy: frame-ancestors` welke sites de editor mogen insluiten |
| **Spellingscontrole / taalpakketten** | `dictionaries=nl_NL en_US` | Beperkt geladen Hunspell-woordenboeken tot Nederlands en Engels (snellere opstart & minder RAM) |
| **Fonts (sterk aanbevolen voor MS Office)** | Mount eigen/huisstijl- en metrisch-compatibele fonts (bijv. Liberation, Carlito voor Calibri, Caladea voor Cambria, of gelicentieerde MS-fonts) naar `/opt/collaboraoffice/share/fonts/truetype/local/` (of stel `--o:remote_font_config.url=...` in) | Voorkomt regelafbreking- en opmaakverschillen tussen MS Word en Collabora Online |
| **Interne CA-certificaten (bij eigen HTTPS)** | Mount interne root-CA (`.pem`) in de container en registreer via `update-ca-certificates` / `--o:ssl.ca_file_path` | Nodig wanneer Collabora via **HTTPS** met een interne/self-signed CA terugbelt naar `wopi.host-url` |
| **Admin console (optioneel)** | `username=<admin>` + `password=<sterk-wachtwoord>` (bereikbaar op `/browser/dist/admin/admin.html`) | Live inzicht in actieve documenten, RAM-gebruik en gebruikerssessies; in productie afschermen op de reverse proxy |
| **Host-routing (Docker Desktop / Linux)** | `extra_hosts: ["host.docker.internal:host-gateway"]` | Laat de Collabora-container de op de host draaiende Quarkus-gateway bereiken |
| **Reverse Proxy & WebSockets (prod)** | Proxy zowel `/browser`, `/hosting/discovery`, `/hosting/capabilities` als `/cool/*/ws` met `Upgrade: websocket` & ruime read-timeouts (≥ 3600s) | Zonder WebSocket-forwarding laadt de Collabora-editor niet of verbreekt de sessie na 60s |
| **Linux capabilities / seccomp** | Standaard Docker werkt; bij strenge container-policies kan `CAP_FOWNER`, `CAP_CHOWN`, `CAP_SYS_CHROOT` of `--o:security.capabilities=false` nodig zijn (bijv. in OpenShift/MicroShift zonder root) | Collabora gebruikt standaard chroot-jails per documentsessie |

### 2. Grafana OTEL-LGTM (`grafana/otel-lgtm:0.31.0`)
Verzamelt gestructureerde WebDAV/WOPI wire-tap logs, OpenTelemetry traces en JVM-metrics:
- **Poorten:** `3000` (Grafana UI), `4317` (OTLP gRPC), `4318` (OTLP HTTP — gebruikt door `quarkus.otel.exporter.otlp.endpoint`).
- **Productie-aandachtspunten:**
  - Vervang de standaard inlog (`admin`/`admin`) via `GF_SECURITY_ADMIN_USER` / `GF_SECURITY_ADMIN_PASSWORD`.
  - Koppel een persistent Docker-volume als Loki-logs en dashboards container-rebuilds moeten overleven, of stuur OTLP rechtstreeks naar een centrale cluster-stack (Grafana/Loki/Tempo/OpenShift Logging).

### 3. De `fnp8-webdav` Quarkus-gateway in Docker ([Dockerfile.jvm](src/main/docker/Dockerfile.jvm))
Standaard gebruikt het project de Red Hat UBI 10 OpenJDK 21 runtime (`registry.access.redhat.com/ubi10/openjdk-21-runtime:1.24`, draait non-root als UID `185`). Wanneer je `fnp8-webdav` zelf als container draait:

1. **Build met FileNet JARs:** bouw lokaal met `.\mvnw.cmd package` (bundelt `Jace.jar` en `p8cel10n.jar` in `target/quarkus-app/lib/`) en bouw het image met `docker build -f src/main/docker/Dockerfile.jvm -t fnp8-webdav:latest .`. *(Let op: push images met propriëtaire IBM-JARs uitsluitend naar een **private** registry.)*
2. **JAAS-configuratie (`jaas.conf.WSI`):** mount als read-only bestand in de container (bijv. `/deployments/config/jaas.conf.WSI`) en zet `FN_JAAS_CONFIG=/deployments/config/jaas.conf.WSI` (of `-Djava.security.auth.login.config=...`).
3. **Custom Truststore / CA-certificaten:** mount een PKCS12/JKS truststore met de CA-certificaten van FileNet WSI, Keycloak OIDC en FileNet GraphQL en geef deze mee via `JAVA_OPTS_APPEND="-Djavax.net.ssl.trustStore=/deployments/certs/truststore.p12 -Djavax.net.ssl.trustStorePassword=..."` zodat `disableSslVerification` altijd **`false`** kan blijven.
4. **HTTPS-certificaten (indien Quarkus zelf TLS termineert):** mount `tls.crt` + `tls.key` (of `keystore.p12`) en activeer `quarkus.http.ssl.certificate.*` op poort `8443` (zie ook de reverse-proxy-optie hieronder).
5. **Ruime `/tmp`-opslag:** `VertxRouterRegistrar` en `WopiRouterRegistrar` streamen grote `PUT`- en WOPI `PutFile`-uploads (tot 500 MB) naar tijdelijke bestanden. Voorzie `/tmp` van een `tmpfs` of `emptyDir` volume met voldoende schijfruimte.
6. **Secrets via environment variables / secret mounts:** injecteer `WOPI_TOKEN_SECRET`, `WOPI_OIDC_CLIENT_SECRET`, `FN_T1_USER` / `FN_T1_PASS` (of gebruik `basic-passthrough` / OIDC) via Docker/Kubernetes Secrets in plaats van bestanden in het image.

### 4. Aanbevolen extra containers voor HTTPS & schaling
- **Reverse Proxy (Caddy, Traefik of Nginx / OpenShift Route):** de schoonste manier om **HTTPS** te bieden voor zowel WebDAV (Windows 11 WebClient vereist HTTPS voor Basic Auth zonder register-hack!) als Collabora Online + WOPI op één domein (bijv. `https://webdav.example.com` + `https://collabora.example.com`), inclusief HSTS, automatische certificaten en WebSocket-proxying.
- **Keycloak (optioneel lokaal):** alleen nodig als je nog geen externe Keycloak/MicroShift-omgeving hebt.
- **Redis / Infinispan (toekomstige uitbreiding):** nodig zodra je meer dan 1 replica van `fnp8-webdav` draait, om `LockManager` (WebDAV + WOPI cross-protocol locks) en `WopiOidcService` sessies te delen tussen pods.

---

## HTTPS & Security-richtlijnen (richting productie)

1. **Altijd HTTPS voor WebDAV én WOPI:** Windows 11 WebClient weigert Basic Auth over plain HTTP en browsers vereisen HTTPS voor `Secure` session cookies en mixed-content-vrije Collabora-iframes. Activeer TLS via een reverse proxy (`quarkus.http.proxy.proxy-address-forwarding=true`) óf rechtstreeks in Quarkus (`quarkus.http.ssl-port=8443`, `quarkus.http.insecure-requests=redirect`).
2. **Schakel trust-all TLS uit:** zet `wopi.oidc-disable-ssl-verification=false` en `env.<ENV>.disableSslVerification=false`; vertrouw uitsluitend je eigen interne CA via een truststore.
3. **Verhard authenticatie:**
   - WebDAV: gebruik `webdav.auth-mode=basic-passthrough` (over HTTPS) of breid uit met OIDC/Bearer/Kerberos in plaats van `service-account`.
   - WOPI: zet `wopi.auth-mode=oidc` (schakelt lokale dev-persona's en de `?user=`-override uit) en stel een sterke random `wopi.token-secret` (≥ 32 bytes) in via een secret manager.
4. **Cookie- & sessiebeveiliging:** voeg het `Secure`-attribuut toe aan `FNP8_WOPI_SID` zodra HTTPS actief is, en voeg PKCE (`S256`) + `nonce`-validatie toe aan de OIDC-flow.

---

## Opgeloste Windows 11 & MS Office praktijk-fixes (via Wire-Tap)

- **MS Word bleef in *Beveiligde weergave* hangen na "Bewerken inschakelen":** `GetHandler` en `HeadHandler` ondersteunen nu RFC 9110 `If-None-Match` → **`304 Not Modified`** (zonder `304` dacht Word dat het bestand tijdens het locken veranderd was en deed direct `UNLOCK`).
- **Grote bestanden (> 10 MB, zoals PDF's) gaven `413 Payload Too Large`:** `quarkus.http.limits.max-body-size=500M` ingesteld met gestreamde disk-uploads.
- **Windows 11 Verkenner sleep-uploads met `multipart/MSDAVEXTPrefixEncoded`:** `PutHandler` pakt de Microsoft-envelop (`<16-hex propLen><XML + #><16-hex fileLen><bytes>`) automatisch uit naar pure bestandsbytes zodat `.pptx`/`.pdf`/`.txt` nooit met `<D:propertyupdate>`-metadata gecorrumpeerd worden.
- **MS Word stuurde `Content-Type: text/xml` voor `.docx`/`.pptx`/`.xlsx`:** `FileNetDavRepository.resolveContentType` corrigeert generieke/foutieve client MIME-types automatisch op basis van bestandsextensie.
- **Windows 11 `PROPPATCH` op `Z:Win32*` properties & `If`-headers:** `urn:schemas-microsoft-com:` Win32-timestamps worden met `200 OK` beantwoord; dubbele punthaken (`<<opaquelocktoken:...>>`) en tagged-list `If`-headers (`<url> (<token>)`) worden genormaliseerd.
- **Nederlandse FileNet `p8cel10n.jar` foutmeldingen:** `FileNetExecutionBridge.isNotFound` controleert locale-onafhankelijk op `ExceptionCode.E_OBJECT_NOT_FOUND` i.p.v. Engelse teksten.
- **Stabiele ETags:** gebaseerd op `Id + Major.Minor + ContentSize` (mutatie van `DateLastModified` bij `checkout()`/`uncheckout()` breekt geen Word-cache meer).
- **MS Word Opslaan als op HTTP WebDAV:** gebruik `http://localhost:8080/<map>/...` of een gemapte schijf (`net use Z: http://localhost:8080`) in plaats van `\\localhost@8080\DavWWWRoot\...` (Word weigert `@` in zijn Opslaan-dialoog). Voeg `http://localhost:8080` optioneel toe aan Word *Vertrouwde locaties* om de gele balk *Beveiligde weergave* bij nieuwe versies te onderdrukken.

---

## Snelle `curl`-checks
```powershell
# Capabilities & MS-WDVME headers bekijken
curl.exe -i -X OPTIONS http://localhost:8080/

# Root-inhoud opvragen (PROPFIND Depth: 1)
curl.exe -i -X PROPFIND -H "Depth: 1" http://localhost:8080/

# Conditional GET (304 Not Modified verificatie)
curl.exe -i -H 'If-None-Match: "<etag>"' http://localhost:8080/docs/test.docx

# Versiegeschiedenis opvragen (RFC 3253 DeltaV)
curl.exe -i -X REPORT -H "Content-Type: application/xml" -d "<D:version-tree xmlns:D='DAV:'/>" http://localhost:8080/docs/test.docx

# Collabora Online WOPI discovery controleren
curl.exe -s -o NUL -w "%{http_code}\n" http://localhost:9980/hosting/discovery
```

## Uitbreiden met extra RFC's (bijv. RFC 5323 SEARCH, RFC 3744 ACL, RFC 5842 BIND)
Voeg eenvoudig nieuwe `@ApplicationScoped` CDI-beans toe die:
- `WebDavMethodHandler` implementeren (wordt automatisch op de Vert.x `Router` en in `OPTIONS Allow` geregistreerd),
- `DavCapabilityProvider` implementeren (voegt compliance-token toe aan de `DAV:` header), en/of
- `PropertyProvider` implementeren (voegt nieuwe XML-properties toe aan `PROPFIND`).
