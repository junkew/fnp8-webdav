# Spring Boot Migratieplan & Architectuurblauwdruk (`fnp8-webdav`)

Dit document geeft een realistische, op gemeten codebase-feiten gebaseerde blauwdruk voor de transitie van **ECM Gateway (`fnp8-webdav`)** van **Quarkus 4 / Vert.x Web** (ontwikkeling / non-prod) naar **Spring Boot 3.4+ / 3.5+ op Java 21** (acceptatie / productie).

Het document is bedoeld voor architectuur-reviews, planning en intake bij enterprise platformteams.

---

## 1. Managementsamenvatting & DTAP-pariteitsadvies

### Huidige status: `Spring-ready` kern gerealiseerd
De codebase is opgeschoond zodat de volledige zakelijke kern, IBM FileNet P8 5.7 integratie, RBAC-engine, PostgreSQL/Filesystem state-store, distributed locking en bulk-ingest **100% framework-onafhankelijk Plain Java 21** zijn:
- **`ecm-gateway-core` (83 hoofdklassen, 1 testklasse):** **0** Quarkus-imports, **0** SmallRye-imports, **0** Jakarta CDI-annotaties (`@ApplicationScoped`, `@Inject`, `Instance<T>`) en **0** Vert.x-imports (`io.vertx.*`). Alleen standaard JDK 21, Jackson (`ObjectNode`/`ArrayNode`), IBM FileNet P8 5.7 `Jace.jar`, HikariCP, Flyway, Caffeine en SLF4J.
- **`ecm-gateway-ingest` (13 hoofdklassen, 2 testklassen):** **0** framework-imports; draait als zelfstandige Plain Java CLI zonder Quarkus of Spring.
- **`ecm-gateway-online` (89 hoofdklassen, 10 testklassen):** bevat uitsluitend de HTTP/protocol-adapterlaag (WebDAV, REST v1, Microsoft Graph OData v4, SharePoint REST, WOPI, security-filters en observability) plus een dunne, scherp afgebakende Quarkus-compositielaag (`QuarkusGatewayConfig`, `QuarkusWopiConfig`, `QuarkusCoreBeans`, `QuarkusRuntimeModeBridge`, `GatewayHealthChecks`, `VertxJsonBridge`).
- **`ecm-admin-portal` (2 Java-klassen, 1 testklasse + React 18/TypeScript UI):** de volledige frontend (`src/main/webui`) is 100% framework-onafhankelijk en zonder aanpassingen herbruikbaar onder Spring Boot.

### Belangrijk architectuuradvies over DTAP-pariteit
Het is prima werkbaar om in een vroege ontwikkel- of PoC-fase lokaal op Quarkus door te bouwen terwijl de kern al 100% Spring-ready is. **Vermijd echter een permanente hybride OTAP-straat waarin Ontwikkel/Test op Quarkus draait en Acceptatie/Productie op Spring Boot:**
- HTTP-routing, URL-normalisatie, TLS/proxy-headers, streaming-backpressure en security-filters gedragen zich subtiel anders tussen **Vert.x/Netty** (Quarkus) en **Embedded Tomcat/Spring MVC** (Spring Boot).
- Voor Windows 11 WebClient (`davclnt.dll`), MS Office WebDAV-locking, Collabora WOPI en SharePoint/Graph OData-paden moeten alle protocol-randgevallen al in Test op **dezelfde HTTP-stack** draaien als in Acceptatie en Productie.
- **Advies:** bouw functioneel door op de huidige `Spring-ready` architectuur zolang de requirements bewegen, maar voer vóór de formele Acceptatiefase een eenmalige cutover uit naar `ecm-gateway-online-spring` en `ecm-admin-portal-spring` zodat heel DTAP op één uniforme Spring Boot-runtime draait.

---

## 2. Gemeten inventarisatie van de codebase (post-refactor)

De onderstaande aantallen zijn rechtstreeks gemeten op de huidige multi-module Maven reactor:

- **100% herbruikbaar zonder wijziging (`0 mandagen`):**
  - `ecm-gateway-core`: **83** Java-bestanden (domeinmodel, FileNet P8 5.7 `FNClient` + `OpenTokenCredentials`, FileNet ACL/Search/Metadata/CBR, RBAC-evaluator, PostgreSQL/Flyway/Filesystem `AppStateStore`, `PostgresLockManager`, `FilteringDavRepository`, naamconventies, zichtbaarheids- en DLP-policies, Jackson `CoreJson`).
  - `ecm-gateway-ingest`: **13** Java-bestanden (2-fasen MDTO/sidecar bulk-ingest + checkpoint ledger).
  - `ecm-admin-portal/src/main/webui`: volledige React 18 + TypeScript + Vite admin-cockpit.
  - Externe configuratie, SQL-migraties (`Flyway`), OpenAPI-specificatie, Docker/OpenShift manifests en OIDC/ISVD-inrichting.
- **Te migreren adapterlaag in `ecm-gateway-online`:**
  - **7 expliciete Quarkus/Vert.x-compositieklassen** die 1-op-1 worden vervangen of verwijderd:
    - `QuarkusGatewayConfig` en `QuarkusWopiConfig` (`@ConfigMapping`) → Spring `@ConfigurationProperties` records.
    - `QuarkusCoreBeans` (CDI `@Produces` / `@Disposes`) → Spring `@Configuration` + `@Bean(destroyMethod = ...)`.
    - `QuarkusRuntimeModeBridge` (`LaunchMode`) → Spring `Environment` / actieve profielen (`prod` / `dev` / `test`).
    - `GatewayHealthChecks` (MicroProfile Health) → Spring Boot Actuator `HealthIndicator` beans.
    - `SecurityPostureValidator` (start-up guard) → Spring `ApplicationRunner` / `@PostConstruct` op `Environment`.
    - `VertxJsonBridge` → **vervalt volledig** omdat Spring MVC en WebClient rechtstreeks met Jackson `ObjectNode`/`ArrayNode` werken.
  - **27 bestanden** met `io.vertx.ext.web` (`Router`, `RoutingContext`) verspreid over:
    - WebDAV protocol (`WebDavRouterRegistrar`, `WebDavMethodRegistry`, 16 RFC 4918/DeltaV handlers).
    - REST/JSON v1 (`RestApiRouterRegistrar`, `RestContentApiHandler`, `RestRbacAdminApiHandler`, `RestRoleAndScopeApiHandler`, `RestDirectoryApiHandler`, `RestUserStateApiHandler`).
    - OData v4 / Microsoft Graph & SharePoint REST (`GraphODataRouterRegistrar`, `GraphFilesApiHandler`, `SharePointCompatRouterRegistrar`, `SharePointRestApiHandler`, `ODataQueryOptions`).
    - WOPI Host (`WopiRouterRegistrar`, `WopiFileHandler`, `WopiUiHandler`, `WopiAuthHandler`).
    - Security & Observability filters (`TransportSecurityFilter`, `RateLimitAndAbuseFilter`, `WebDavAuthFilter`, `GatewayWireTapFilter`, `RedirectUrlValidator`).
  - **22 bestanden** met Vert.x `JsonObject` / `JsonArray` (worden direct Jackson `ObjectNode` / `ArrayNode`, waarmee de JSON-serialisatie in `online` en `core` weer één geheel vormt).
  - **56 bestanden totaal** in `ecm-gateway-online` die enige `io.vertx.*`-import hebben (inclusief buffers, HTTP-headers en streaming-helpers zoals `HttpStreamUtil`).
  - **9 `@QuarkusTest` integratiesuites** in `ecm-gateway-online` + **1 `@QuarkusTest`** in `ecm-admin-portal` (= **10 testsuites** die overgaan naar `@SpringBootTest(webEnvironment = RANDOM_PORT)`).
- **Te migreren BFF in `ecm-admin-portal`:**
  - Slechts **2 Java-klassen**: `PortalGatewayProxy` (HTTP reverse proxy + TLS-configuratie naar `:8443`) en `PortalHealthChecks` (Actuator `HealthIndicator`).

---

## 3. Migratie-opties & inspanningsschatting

Omdat `ecm-gateway-core` en `ecm-gateway-ingest` nu 100% Plain Java zijn, is het risico op de meest foutgevoelige onderdelen (IBM FileNet JACE `OpenTokenCredentials`, RBAC-maskers, PostgreSQL locking, naamconventies en versies) teruggebracht tot **nul**. De resterende inspanning zit puur in de HTTP/servlet-laag en ketentests.

### Optie 1 (Aanbevolen voor Acceptatie & Productie): Idiomatische Spring Boot 3.4/3.5 + Embedded Tomcat + Java 21 Virtual Threads
Volledig standaard enterprise Spring Boot zonder Vert.x-afhankelijkheden, passend binnen gangbare OpenShift/bank/overheid Spring Boot starters en security-baselines.

- **Totale doorlooptijd (klassiek / handmatig):** **10 tot 13 mandagen** (ca. 2 tot 2,5 sprintweken voor 1 senior Java-ontwikkelaar).
- **Totale doorlooptijd (AI-ondersteunde migratie + grondige handmatige review & ketentest):** **5 tot 8 mandagen** (3–5 dagen code-migratie + 2–3 dagen live ketentest).
- **Opbouw per onderdeel:**
  - **Stap A — Spring Boot bootstrap, configuratie, Actuator & core-wiring (`1 – 1,5 dag`):**
    - Nieuwe module `ecm-gateway-online-spring` met `spring-boot-starter-web`, `spring-boot-starter-actuator`, `opentelemetry-spring-boot-starter` en `spring.threads.virtual.enabled=true`.
    - Vervangen van `QuarkusGatewayConfig`, `QuarkusWopiConfig`, `QuarkusCoreBeans`, `QuarkusRuntimeModeBridge`, `GatewayHealthChecks` en `SecurityPostureValidator`.
    - TLS 1.3 / HTTPS-only configuratie (`server.ssl.*`, `server.http2.enabled=true`, `server.forward-headers-strategy=framework`).
  - **Stap B — Security- & Observability-filterketen (`1,5 – 2 dagen`):**
    - Omzetten van `TransportSecurityFilter`, `RateLimitAndAbuseFilter`, `GatewayWireTapFilter`, `WebDavAuthFilter`, `WebDavRbacEnforcer` en `RedirectUrlValidator` naar geordende `OncePerRequestFilter`-beans (`FilterRegistrationBean`).
    - Hergebruik van `KeycloakOidcClient`, `OidcSessionStore` (PostgreSQL/FS), `SecurityAlertEmitter` en `ContentDownloadRateLimiter` (beperkte `RoutingContext` → `HttpServletRequest` aanpassingen).
  - **Stap C — WebDAV Servlet & 16 protocol-handlers (`2,5 – 3 dagen`):**
    - Dedicated `WebDavDispatcherServlet` (uitbreiding van `jakarta.servlet.http.HttpServlet` met override op `service(...)` zodat alle 16 RFC 4918 / DeltaV / MS-WDVME HTTP-methodes zonder beperking door Tomcat worden doorgelaten).
    - Omzetten van `HttpStreamUtil` naar `HttpServletRequest.getInputStream()` / `HttpServletResponse.getOutputStream()` streaming met `Content-Length` en 500 MB disk-spooling.
    - Omzetten van de 16 WebDAV-handlers (XML-parsing/rendering, `MsDavExtEnvelopeUnwrapper` en core-aanroepen blijven vrijwel ongewijzigd).
  - **Stap D — REST v1, Microsoft Graph OData v4, SharePoint REST & WOPI Host (`2,5 – 3 dagen`):**
    - Omzetten van de 5 REST v1 handlers, Graph/SharePoint OData-handlers en 4 WOPI-handlers naar Spring `@RestController` / `ResponseEntity` / `StreamingResponseBody`.
    - Verwijderen van `VertxJsonBridge` en direct gebruik van Jackson `ObjectNode` / `ArrayNode` uit `ecm-gateway-core`.
  - **Stap E — `ecm-admin-portal-spring` BFF + Static React UI (`0,5 – 1 dag`):**
    - Vervangen van `PortalGatewayProxy` (via `RestClient` of `java.net.http.HttpClient` streaming proxy) en `PortalHealthChecks`, en serveren van de bestaande `dist/` React-build uit `classpath:/static/`.
  - **Stap F — Integratietests, kwaliteitsgate & live ketentest (`2 – 2,5 dagen`):**
    - Omzetten van de 10 `@QuarkusTest` suites naar `@SpringBootTest(webEnvironment = RANDOM_PORT)` (de bestaande `java.net.http.HttpClient` assertions blijven grotendeels intact en fungeren als regressie-harnas).
    - Volledige Checkstyle / SpotBugs / SonarQube controle.
    - Live ketentest tegen FileNet P8 5.7 CPE, Keycloak OIDC, Collabora Online, Windows 11 Verkenner WebDAV, MS Word locking, Graph OData en SharePoint REST (`PowerShell 5.1` + `curl`).

### Optie 2 (Snelle tussenstap, alleen indien toegestaan door platformteam): Spring Boot + Embedded Vert.x Web
Spring Boot regelt lifecycle, `@ConfigurationProperties`, Actuator, OpenTelemetry, logging en packaging, terwijl een door Spring beheerde Vert.x `HttpServer` de bestaande 27 `RoutingContext`-handlers en filters vrijwel ongewijzigd blijft draaien.
- **Totale doorlooptijd:** **4 tot 6 mandagen**.
- **Voordeel:** minimale code-wijziging op de gevoelige WebDAV- en streaming-laag; 100% identiek HTTP-gedrag met huidige Quarkus-ontwikkeling.
- **Nadeel:** niet elk enterprise platformteam keurt een embedded Vert.x HTTP-server naast of in plaats van Tomcat goed, en sommige corporate Spring Security/audit starters verwachten een standaard Servlet-container (`jakarta.servlet.Filter`). Stem dit vooraf expliciet af met de platform-architecten; bij twijfel is **Optie 1** de veilige langetermijnkeuze.

---

## 4. Doelarchitectuur onder Spring Boot 3.4 / 3.5

De Maven multi-module reactor kan tijdens de migratie naast elkaar blijven bestaan (zonder risico voor lopend werk), waarna de Quarkus-modules bij definitieve cutover kunnen worden uitgefaseerd:

```text
fnp8-webdav (ecm-gateway-parent)
├── ecm-gateway-core/              100% Plain Java 21 (ONGEWIJZIGD hergebruikt)
├── ecm-gateway-ingest/            100% Plain Java 21 CLI (ONGEWIJZIGD hergebruikt)
├── ecm-gateway-online-spring/     Spring Boot 3.4/3.5 + Embedded Tomcat + Virtual Threads
│   ├── config/                    SpringGatewayProperties, SpringWopiProperties, SpringCoreConfiguration
│   ├── health/                    GatewayHealthIndicators (Actuator /actuator/health/readiness & liveness)
│   ├── security/                  OncePerRequestFilter-keten + Tomcat/Firewall configuratie
│   ├── protocol/webdav/           WebDavDispatcherServlet (ServletRegistrationBean voor 16 HTTP-verbs)
│   ├── protocol/rest/             @RestController voor /api/v1/* (direct Jackson ObjectNode)
│   ├── protocol/odata/            @RestController voor /graph/v1.0/* & /_api/web/*
│   └── protocol/wopi/             @RestController voor /wopi/*
└── ecm-admin-portal-spring/       Spring Boot BFF + ongewijzigde React 18/Vite static assets
```

### 1-op-1 mapping van de geïsoleerde Quarkus-adapterlaag
- `QuarkusGatewayConfig` → `@ConfigurationProperties("gateway")` record dat direct `GatewayConfig` implementeert.
- `QuarkusWopiConfig` → `@ConfigurationProperties("wopi")` record dat direct `WopiConfig` implementeert.
- `QuarkusCoreBeans` → `@Configuration public class SpringCoreConfiguration` met exact dezelfde `@Bean`-methodes; `@Disposes` wordt `@Bean(destroyMethod = "shutdown")` / `destroyMethod = "closeQuietly"`; CDI `Instance<T>` wordt rechtstreeks Spring `List<T>` constructor/method-injectie.
- `QuarkusRuntimeModeBridge` → `ApplicationRunner` die `RuntimeMode.set(RuntimeMode.PRODUCTION / DEVELOPMENT / TEST)` vult op basis van Spring `Environment.acceptsProfiles(...)`.
- `GatewayHealthChecks` → `HealthIndicator` beans onder `/actuator/health/liveness` en `/actuator/health/readiness` (met optionele pad-alias `/q/health/*` als bestaande OpenShift probes nog niet worden aangepast).
- `VertxJsonBridge` → vervalt volledig.

---

## 5. Kritische Tomcat & Spring Boot valkuilen (verplichte verificatiepunten)

Een standaard Spring Boot WebMVC-configuratie breekt op een aantal punten die voor WebDAV, Microsoft Graph en SharePoint cruciaal zijn. Neem onderstaande zes maatregelen expliciet op in de Spring Boot implementatie:

1. **WebDAV niet-standaard HTTP-methodes (`PROPFIND`, `PROPPATCH`, `MKCOL`, `LOCK`, `UNLOCK`, `COPY`, `MOVE`, `CHECKIN`, `CHECKOUT`, `UNCHECKOUT`, `REPORT`):**
   - Spring `DispatcherServlet` verwerkt standaard alleen `GET/POST/PUT/DELETE/PATCH/HEAD/OPTIONS` en blokkeert overige WebDAV-methodes met `405 Method Not Allowed` of `501 Not Implemented`.
   - **Oplossing:** registreer een eigen `WebDavDispatcherServlet extends HttpServlet` via `ServletRegistrationBean` die `service(HttpServletRequest, HttpServletResponse)` overschrijft en rechtstreeks dekt voor WebDAV-paden, terwijl `/api/v1/*`, `/graph/v1.0/*`, `/_api/*`, `/sites/*`, `/wopi/*` en `/actuator/*` via `DispatcherServlet` lopen (of routeer via een top-level `Filter`/`HandlerMapping` met `DispatcherServlet.setDispatchOptionsRequest(true)`).
2. **Speciale tekens in Graph OData (`:`) en SharePoint REST (`'`, `(`, `)`):**
   - Paden zoals `/graph/v1.0/drives/default/root:/Map/Bestand.docx:/content` en `/_api/web/Lists/GetByTitle('Documents')/RootFolder/Files/Add(url='test.txt',overwrite=true)` bevatten dubbele punten, quotes en haakjes.
   - **Oplossing:** configureer Tomcat via `WebServerFactoryCustomizer<TomcatServletWebServerFactory>` met `relaxedPathChars` en `relaxedQueryChars` (waar nodig voor SharePoint/OData) én stem een eventuele Spring Security `StrictHttpFirewall` zorgvuldig af zonder path-traversal (`..`, `%2e%2e`, `;`) toe te staan.
3. **500 MB streaming uploads/downloads zonder memory-piek:**
   - Zet `spring.servlet.multipart.enabled=false` voor ruwe WebDAV `PUT`, REST `PUT /api/v1/nodes/content`, Graph `:/content`, SharePoint `Files/Add` en WOPI `PutFile` endpoints (anders probeert Tomcat multipart-enveloppen zelf te parsen en breekt `MsDavExtEnvelopeUnwrapper` of grote streams).
   - Lees ruwe payloads rechtstreeks via `HttpServletRequest.getInputStream()` naar een gecontroleerde temp-file met harde byte-limiet (500 MB) en retourneer downloads via `StreamingResponseBody` + `spring.threads.virtual.enabled=true` (Java 21 Virtual Threads vervangen de Vert.x worker-offload zonder thread-pool uitputting).
4. **OpenShift reverse-proxy & TLS-terminatie:**
   - Vervang `quarkus.http.proxy.proxy-address-forwarding=true` door `server.forward-headers-strategy=framework` (alleen activeren wanneer `gateway.security.trust-forwarded-headers=true`, gelijk aan de huidige fail-closed hardening).
   - Behoud TLS 1.3 (`server.ssl.enabled-protocols=TLSv1.3`), HSTS, CSP en fail-closed `RedirectUrlValidator`.
5. **Filtervolgorde, rate-limiting & Loki/OTel wire-tap:**
   - Handhaaf de exacte filtervolgorde met `@Order` op `FilterRegistrationBean`:
     1. `TransportSecurityFilter` (HTTPS-only + security headers)
     2. `GatewayWireTapFilter` (latency, status, client-detectie, MDC naar OTLP/Loki)
     3. `RateLimitAndAbuseFilter` (per-IP en per-user bescherming)
     4. `WebDavAuthFilter` (Keycloak Bearer JWT / OIDC-sessie / fail-closed authenticatie)
     5. Protocol-dispatch (WebDAV / REST / Graph / SharePoint / WOPI)
6. **FileNet P8 5.7 `Jace.jar` & Virtual Thread context-isolatie:**
   - `FNClient` beheert `UserContext` en `OpenTokenCredentials` al thread-geïsoleerd met een strikte `try { ... } finally { pop(); }` discipline (inclusief `Credentials.push()`/`pop()`).
   - Let onder Java 21 Virtual Threads (`spring.threads.virtual.enabled=true`) op eventuele `synchronized`-pinning in oudere IBM JACE/SOAP-clients; blijf bij voorkeur gebruikmaken van de begrensde `VirtualThreadExecutor` uit `ecm-gateway-core` of configureer een begrensde concurrency-limiet (`gateway.concurrency.max-in-flight`) zodat de FileNet CPE niet overbelast raakt.

---

## 6. Aanbevolen stappenplan voor de cutover naar Acceptatie / Productie

- **Fase 1 — Platform-afstemming (`0,5 dag`):**
  - Bevestig met het enterprise platformteam: Spring Boot doelversie (`3.4.x` of `3.5.x`), Java 21 Virtual Threads, OpenShift probes (`/actuator/health/*`), en keuze tussen **Optie 1 (Tomcat)** of **Optie 2 (Embedded Vert.x)**.
- **Fase 2 — Basis & Core-wiring (`1 – 1,5 dag`):**
  - Voeg `ecm-gateway-online-spring` en `ecm-admin-portal-spring` toe aan de root `pom.xml`.
  - Implementeer `SpringGatewayProperties`, `SpringWopiProperties`, `SpringCoreConfiguration`, Actuator health checks en startup-validatie.
  - Verifieer dat de applicatie start tegen zowel `memory`, `filesystem` als `filenet` + `postgresql` met alle `ecm-gateway-core` beans actief.
- **Fase 3 — Security-filters & Protocol-adapters (`5 – 7 dagen`):**
  - Port de filterketen, `WebDavDispatcherServlet` + 16 WebDAV-handlers, REST v1, Graph OData v4, SharePoint REST en WOPI Host.
  - Port `ecm-admin-portal-spring` (2 BFF-klassen + static React UI).
- **Fase 4 — Geautomatiseerde regressietests & kwaliteitsgate (`1,5 – 2 dagen`):**
  - Port alle 10 `@QuarkusTest` suites naar `@SpringBootTest(webEnvironment = RANDOM_PORT)`.
  - Draai `.\mvnw.cmd install -Pquality` (0 Checkstyle violations, 0 SpotBugs High, 0 compiler warnings, SonarQube groen).
- **Fase 5 — Live Acceptatie-ketentest (`2 dagen`):**
  - Valideer alle eindgebruikers- en integratiepaden tegen de echte Acceptatie-stack (FileNet P8 5.7 CPE, Keycloak OIDC + `OpenTokenCredentials`, IBM ISVD, PostgreSQL multi-pod, Collabora Online, Grafana/Loki):
    - Windows 11 Verkenner WebDAV (`\\host@SSL\DavWWWRoot\`) + MS Word openen, opslaan, locking en versies.
    - Collabora Online co-authoring via `/wopi/ui` en cross-protocol lock-isolatie met MS Word.
    - Admin Portal (`:8444`) RBAC, FileNet Native ACL, simulator en audit-log.
    - Microsoft Graph (`/graph/v1.0/drives/default/...`) en SharePoint OData (`/_api/web/Lists/GetByTitle('Documents')/...`) CRUD + upload/download.
    - Multi-pod failover-test (2+ OpenShift pods achter één loadbalancer zonder sticky sessions voor locks/OIDC-sessies).
