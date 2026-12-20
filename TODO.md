# TODO & Enterprise Roadmap — ECM Gateway (`nl.ecm.gateway`)

Overzicht van toekomstige uitbreidingen en onderzoekspunten naast de huidige werkende basis (`ecm-gateway-core`, `ecm-gateway-online` met WebDAV/WOPI/Security Hardening en `ecm-gateway-ingest` met MDTO JSON/XML PoC).

---

## 1. Windows 11 Verkenner & Native Desktop UX (Fase 2)

- [ ] **Windows Cloud Files API (`cfapi`) Sync Client + `/api/sync/*` HTTPS-adapter**
  - Slanke C# (.NET 8/9) Windows 11 Sync Engine (uitrol via Intune/MSIX) die praat tegen een HTTPS Sync/REST-adapter op `ecm-gateway-online` (100% hergebruik van `FilteringDavRepository`, mapregels, naamconventies, locks en alle ECM-backends zoals IBM FileNet P8 en OpenText).
  - Doelen: native zijbalk-ingang naast OneDrive (*"ECM Dossiers"*), Files On-Demand (0-byte placeholders), eigen status-iconen/kleurbadges & kolommen (*ZaakNummer*, *Status*), rechtermuisknop-acties (*Metadata*, *Versiegeschiedenis*, *Openen in Collabora*), echte Windows Toast-notificaties met Nederlandse blokkaderedenen en native Keycloak/Entra OIDC + MFA zonder WebClient-beperkingen.
- [ ] **Virtuele `desktop.ini` iconen & `InfoTip` fine-tunen op beheerde Windows 11-werkplekken**
  - Testen op domein-/Intune-werkplekken (zowel UNC `\\...` als gemapte schijfletter `Z:`) en eventueel eigen huisstijl-`.ico`-set overwegen.
- [ ] **Rolbeperking op slimme map-prefixen (`@archief`, `@structuur`)**
  - Alleen bepaalde rollen (bijv. dossierbeheerders) mogen mappen op slot zetten of structuurregels afdwingen.

---

## 2. SharePoint Online & Metadata-verrijking

- [ ] **HTTPS REST Intake API + SharePoint Online koppeling (SPFx / Power Automate)**
  - Knop *"Archiveer naar ECM"* in SharePoint Online die geselecteerde documenten **inclusief alle SharePoint-kolommen en versies** server-to-server overzet naar `ecm-gateway-online`.
- [ ] **Browser-based Mapstructuur- & Metadata-beheertool**
  - Uitbreiding van `/wopi/ui` (of aparte `/intake`-extensie) voor beheer van mappenbomen, verplichte ECM-velden en het verrijken van documenten uit een staging-/postvak-in map.
- [ ] **Automatische document-metadata extractie (`MetadataEnricher`)**
  - Aparte extensie (bijv. Apache Tika / POI) die bij `PUT` automatisch Office-/PDF-eigenschappen (`Title`, `Author`, `Subject`, custom properties) uitleest en wegschrijft naar het ECM.

---

## 3. Multi-ECM & Extra Protocollen

- [ ] **Tweede ECM-adapter implementeren (bijv. OpenText Content Server / Extended ECM)**
  - Nieuwe `@ApplicationScoped` implementatie van `DavRepository` + `DavVersionRepository` in `ecm-gateway-core` (inclusief meelopen in `RepositoryContractTest`).
- [ ] **Optionele SFTP-adapter (`nl.ecm.gateway.protocol.sftp` via Apache MINA SSHD)**
  - Alleen toevoegen bij een concrete B2B / scanstraat / batch-aanlevering die geen HTTPS/REST spreekt (inclusief SSH-key beheer, aparte SSH rate-limiting en `.filepart` afhandeling; géén FTPS i.v.m. passive ports/NAT/TLS-complexiteit).

---

## 4. High-Volume MDTO Bulk Ingest (`ecm-gateway-ingest` — 10–30 TB schaal)

- [ ] **PostgreSQL `IngestLedger` (JDBC)**
  - Productie-implementatie van `IngestLedger` voor miljoenen bestanden met snelle herstartbaarheid, retry-queues en foutenrapportage.
- [ ] **Extra Europese sidecar-parsers (`MetadataSidecarParser`)**
  - Ondersteuning naast MDTO (JSON/XML) voor **E-ARK CSIP**, **PREMIS** en **Dublin Core**.
- [ ] **Antivirus / ICAP-scanstap in de staging-pijplijn**
  - Malware- en zip-bomb-controle op `.zip`, `.msi` en overige binaire bestanden vóór ECM-ingest, met automatische quarantaine.
- [ ] **Adaptieve backpressure & Grafana Bulk-Ingest Dashboard**
  - Dynamische worker-throttling op basis van FileNet-latentie, plus metrics (`docs/sec`, `MB/sec`, `ETA`, `quarantine`) en FileNet `UpdatingBatch` / S3 Fixed Content Device tuning.

---

## 5. Enterprise Security & OpenShift / MicroShift Operations

- [ ] **Grafana / Loki Alert Rules activeren**
  - De LogQL-queries uit `SECURITY.md` opnemen als geprovisionde Grafana Alert Rules met notificatiekanaal (Teams / e-mail / SIEM) voor `HIGH`/`CRITICAL` `SECURITY_ALERT`s.
- [ ] **OpenShift / MicroShift deployment manifests (Helm / Kustomize)**
  - Productie-manifesten met TLS `Route`, `gateway.security.trust-forwarded-headers=true`, Kubernetes Secrets / Vault voor `WOPI_TOKEN_SECRET` en OIDC client secret, en geautomatiseerde `LaunchMode.NORMAL` posture-verificatie.

---

## 6. Java Architecture, Scalability & Production Hardening (20.000+ users / Multi-Pod)

- [x] **Connection pooling & versioned schema migrations (`PostgresDataSourceProvider` + HikariCP)**
  - `PostgresAppStateStore` draait nu op een lazy-initialized HikariCP connection pool (`max-pool-size=20`, `min-idle=2`, `@PreDestroy` cleanup) met geversioneerde, idempotente migraties in `ecm_schema_migrations` (V1 AppState, V2 WebDAV locks, V3 OIDC sessies/states).
- [x] **Streaming downloads/uploads in `RestContentApiHandler` & `PortalGatewayProxy` + XSS sandboxing**
  - Chunked streaming met Vert.x `writeQueueFull()`/`drainHandler` backpressure in `HttpStreamUtil`, `GetHandler`, `RestContentApiHandler` (`TempFileUploadStreamer` bij upload) en `PortalGatewayProxy` (disk spill > 1 MB), inclusief `Content-Disposition: attachment` + `Content-Security-Policy: sandbox` op `200`, `206 Range` en `/api/v1/nodes/content`.
- [x] **Multi-pod shared state (`PostgresLockManager`, `DelegatingLockManager`, `OidcSessionStore`)**
  - `InMemoryLockManager` overgezet op `ReentrantReadWriteLock`; nieuwe cluster-safe `PostgresLockManager` (`pg_advisory_xact_lock`) en PostgreSQL-backed `OidcSessionStore` schakelen automatisch in bij `gateway.state.backend=postgresql` (`gateway.cluster.lock-backend=auto`, `gateway.cluster.session-backend=auto`).
- [x] **FileNet CPE round-trip reductie & Virtual Thread bulkhead (`FileNetExecutionBridge` / `VirtualThreadExecutor`)**
  - `FileNetExecutionBridge` gebruikt standaard unfetched `Domain.getInstance` + `ObjectStore.getInstance` (-2 SOAP round-trips per request) en heeft `probeReadiness()`. `VirtualThreadExecutor` heeft een configureerbare `Semaphore`-bulkhead (`max-concurrent-backend-calls=128`, `503` + `Retry-After: 2`) en `awaitTermination(...)` op `@PreDestroy`.
- [x] **Kubernetes / OpenShift Health Probes & Custom OTel Business Metrics**
  - `quarkus-smallrye-health` (`/q/health/live`, `/q/health/ready`) op zowel `ecm-gateway-online` als `ecm-admin-portal`, plus OpenTelemetry metrics in `GatewayMetrics` (`ecm.gateway.requests`, `ecm.gateway.request.duration`, `ecm.gateway.content.download.bytes`, `ecm.gateway.bulkhead.active/rejected`).
- [x] **Geautomatiseerde tests voor gzip, Range/REST-sandboxing, probes, bulkhead & Portal security headers**
  - Geverifieerd in `SecurityHardeningTest` en `PortalHealthAndUiTest` (47/47 tests groen, inclusief echte `Content-Encoding: gzip` op raw Vert.x `Router` routes).
- [ ] **Optioneel: Gedeelde cluster rate-limit counters (Redis / Infinispan)**
  - Huidige per-pod rate-limiter beschermt elke pod onafhankelijk; bij 4+ pods kan een gedeelde Redis-counter de globale limiet exact over alle pods heen optellen.
- [x] **FileNet P8 (`Jace.jar`) -> OpenSearch Full-Text Indexer & `OpenSearchClient` (DLS/FLS)**
  - `OpenSearchClient`, `DocumentTextExtractor` (UTF-8/XML/OOXML `.docx`/`.xlsx`/`.pptx`/PDF), `EcmOpenSearchIndexer` (incl. live FileNet `AccessPermission` -> `allowed_principals`/`allowed_groups` DLS), `POST /api/v1/search/reindex`, incrementele WebDAV/REST-indexering en `/q/health/ready` OpenSearch-probe gebouwd en geverifieerd (48/48 tests groen).
- [ ] **Optioneel: FileNet ACCE Event Action / Subscription voor wijzigingen buiten de gateway**
  - Registreert via `Jace.jar` een Event Action op `Document`/`Folder` (`CreationEvent`, `UpdateEvent`, `UpdateSecurityEvent`, `DeletionEvent`) zodat ook wijzigingen direct in ACCE/Navigator realtime naar OpenSearch pushen.

---

## 7. Kubernetes vs. OpenShift Multi-Pod Checklist (MicroShift -> OpenShift)

Concrete aandachtspunten bij de overstap van single-node MicroShift / standaard Kubernetes naar multi-pod OpenShift (`deploy/openshift/` Kustomize/Helm):

- [ ] **OpenShift `restricted-v2` SCC (Arbitrary Random UID) & writable `/tmp`**
  - Nooit een vaste `runAsUser` hardcoden in de `Deployment`; container-bestanden groep-`0` leesbaar maken (`chgrp -R 0` / `chmod -R g=u`) en poorten `> 1024` aanhouden (`8443`/`8444` zijn al veilig).
  - Bij `readOnlyRootFilesystem: true` verplicht een `emptyDir` (bijv. `sizeLimit: 2Gi`) mounten op `/tmp` (`java.io.tmpdir`) voor `TempFileUploadStreamer` en `PortalGatewayProxy` upload-spills.
- [ ] **OpenShift `Route` (HAProxy) WebDAV- & 500 MB upload-configuratie**
  - Annotatie `haproxy.router.openshift.io/timeout: 300s` toevoegen (standaard `30s` breekt grote WebDAV-uploads en trage FileNet-calls af met `504 Gateway Timeout`).
  - Gebruik `tls.termination: reencrypt` + `Service`-annotatie `service.beta.openshift.io/serving-cert-secret-name` zodat OpenShift pod-TLS-certificaten automatisch uitgeeft en roteert (direct bruikbaar via `quarkus.http.ssl.certificate.files` / `key-files`).
  - Controleer dat externe WAF / F5 / API Gateways vóór OpenShift alle RFC 4918/3253 WebDAV-methodes doorlaten (`PROPFIND`, `MKCOL`, `LOCK`, `UNLOCK`, `MOVE`, `COPY`, `PROPPATCH`, `REPORT`).
  - Zet `gateway.security.trust-forwarded-headers=true` en zorg dat de buitenste load balancer client-gespoofte `X-Forwarded-For` headers stript vóórdat HAProxy het echte client-IP toevoegt.
- [ ] **Automatische Enterprise CA-trust (`config.openshift.io/inject-trusted-cabundle`)**
  - Maak een lege `ConfigMap` met label `config.openshift.io/inject-trusted-cabundle: "true"` zodat OpenShift automatisch `ca-bundle.crt` injecteert voor vertrouwde TLS richting Keycloak, IBM FileNet CPE en PostgreSQL (zonder ooit `disable-ssl-verification=true` te gebruiken).
- [ ] **Zero-downtime rolling updates & hoge beschikbaarheid**
  - `lifecycle.preStop` met `sleep 5` + `terminationGracePeriodSeconds: 30` (geeft HAProxy tijd om de pod uit endpoints te halen voordat `VirtualThreadExecutor` binnen `15s` lopende uploads afrondt).
  - `PodDisruptionBudget` (`minAvailable: 1`) en `topologySpreadConstraints` over worker nodes/zones, gekoppeld aan `/q/health/live` en `/q/health/ready`.
- [ ] **Multi-pod state & OVN-Kubernetes `NetworkPolicy`**
  - In productie altijd `gateway.backend=filenet` en `gateway.state.backend=postgresql` (activeert automatisch `PostgresLockManager` en PostgreSQL `OidcSessionStore` — essentieel omdat Windows Explorer `WebClient` geen HAProxy sticky cookies volgt!). Nooit `filesystem`-state of `RWO`-PVCs delen tussen pods.
  - Expliciete `NetworkPolicy`-regels opnemen: ingress vanaf `openshift-ingress` (Routes) en `ecm-admin-portal` -> `ecm-gateway-online:8443`; egress naar IBM FileNet CPE, Keycloak, PostgreSQL (`5432`) en OpenShift OTel Collector (`4318`).
