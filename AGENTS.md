# AGENTS.md — ECM Gateway (`fnp8-webdav`)

Compact project rules for AI coding agents working in this repository. Keep instructions brief and prefer targeted reads/aggregations over dumping large files or raw logs.

## Architecture & Build
- Multi-module Maven reactor (`Java 21`, `Quarkus 4.0.2.1`, `Vert.x Web`, `Checkstyle`):
  - `ecm-gateway-core`: 100% Plain Java 21 domain model, RBAC, PostgreSQL/FS state, locks, `/dav/uploads` chunked staging, FileNet P8 5.7 `FNClient`/`Jace.jar` adapter & native CPE CBR setup.
  - `ecm-gateway-online`: HTTPS-only (`:8443`, HTTP/2 + TLS 1.3 + gzip) WebDAV (incl. 51-char `ecm_dav_...` phantom tokens & chunked uploads), REST/JSON `/api/v1/*`, OData/Graph `/graph/v1.0/*`, SharePoint `/_api/web/*`, WOPI, `/q/health/*`, OTLP/Loki.
  - `ecm-gateway-ingest`: 100% Plain Java bulk ingest module.
  - `ecm-admin-portal`: HTTPS BFF + React/TS RBAC, smart-folder & Dev Hulp (`/#dev-help`) UI (`:8444`).
- Changes in `ecm-gateway-core` are NOT hot-reloaded by `ecm-gateway-online` `quarkus:dev`. Always run `.\mvnw.cmd -pl ecm-gateway-core install` (or use `.\scripts\dev.ps1 up` which auto-rebuilds `core`) and restart `ecm-gateway-online`.
- In PowerShell, always double-quote `-D` properties containing dots (e.g. `"-Dgateway.backend=filenet"`).

## Local Dev Workflow & Config Hygiene
- Single source of truth for local environment variables: root `.env` only (never recreate duplicate `ecm-gateway-online/.env` or `.env.opensearch`).
- Standard developer CLI: `.\scripts\dev.ps1` (`init`, `doctor`, `up`, `down`, `restart`, `status`, `verify`, `dav-reset`, `export-images`, `import-images`, `push-images`).
- Modular Docker Compose (`docker-compose.yml` + included `deploy/compose/opensearch.yml`):
  - Default: `lgtm` (`:3000` / `:4318`) + `collabora` (`:9980`)
  - Opt-in profiles: `app` (gateway `:8443` + portal `:8444`), `search` (OpenSearch `:9200` + Dashboards `:5601`), `quality` (SonarQube `:9000`), `db` (local Postgres `:5432`).
- After editing compose files, recreate affected containers (`.\scripts\dev.ps1 restart`) so running containers do not drift from Git.

## Code & Documentation Rules
- Zero Checkstyle violations (`AvoidStarImport`, `UnusedImports`, `RedundantImport`), zero SpotBugs High findings, and zero compiler warnings before finishing (`.\scripts\dev.ps1 verify`).
- Never use Markdown tables (`| --- |`) in any `.md` file in this repository (Eclipse Mylyn WikiText `TableBlock` crashes on them). Use bullet lists instead.
- Keep only `README.md`, `SECURITY.md`, and `AGENTS.md` in the repository root; place all other guides in `docs/`.
- Design for multi-pod OpenShift deployments: no unshared in-memory state for locks/sessions/tokens/pending writes; keep short-TTL caches strictly read-only and invalidatable.

## Local Dev Ports (Default — Bound to `127.0.0.1`)
- `https://localhost:8443`: `ecm-gateway-online` (WebDAV, REST v1, OData/Graph, SharePoint, WOPI)
- `https://localhost:8444`: `ecm-admin-portal` (Admin UI & `/#dev-help` Dev Hulp + Ghost Token)
- `http://localhost:3000`: Docker Grafana / Loki proxy (Loki is proxied here, NOT `:3100`; OTLP ingest on `:4318`)
- `http://localhost:9980`: Docker Collabora Online
- `https://localhost:9200` / `https://localhost:5601`: Docker OpenSearch & Dashboards (`--profile search`, native FileNet CPE `fncm_*` CBR indices only)
- `http://localhost:9000`: Docker SonarQube Community (`--profile quality`)
- `localhost:5432`: Optional local PostgreSQL 16 (`--profile db`)

## Public Repository Privacy Rules
- Never commit `.env`, `.env.*`, `ecm-gateway-online/.env`, `filenet.properties`, `local-repo/`, `sandbox-data/`, `sandbox-state/`, `dist-images/`, `deploy/openshift/overlays/local/`, certificates/keys, personal user directory paths, or private lab hostnames/IPs.

## Project Skills (Load On-Demand)
- `.agents/skills/filenet-jace/SKILL.md`: FileNet P8 5.7 `Jace.jar` API & cache guardrails.
- `.agents/skills/loki-logs/SKILL.md`: Token-efficient log aggregation & Grafana/Loki queries.
- `.agents/skills/safe-git-push/SKILL.md`: Pre-commit verification & public-repo secret/hygiene scan.
