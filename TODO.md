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
