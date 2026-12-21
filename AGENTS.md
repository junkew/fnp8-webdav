# AGENTS.md — ECM Gateway (`fnp8-webdav`)

Compact project rules for AI coding agents working in this repository. Keep instructions brief and prefer targeted reads/aggregations over dumping large files or raw logs.

## Architecture & Build
- Multi-module Maven reactor (`Java 21`, `Quarkus 4.0.1`, `Vert.x Web`, `Checkstyle`):
  - `ecm-gateway-core`: domain model, RBAC, PostgreSQL/FS state, locks, FileNet P8 5.7 `Jace.jar` adapter, OpenSearch indexer & native CBR setup.
  - `ecm-gateway-online`: HTTPS-only (`:8443`, HTTP/2 + TLS 1.3 + gzip) WebDAV, REST/JSON `/api/v1/*`, WOPI, `/q/health/*`, OTLP/Loki.
  - `ecm-gateway-ingest`: bulk ingest module.
  - `ecm-admin-portal`: HTTPS BFF + RBAC/smart-folder UI (`:8444`).
- Changes in `ecm-gateway-core` are NOT hot-reloaded by `ecm-gateway-online` `quarkus:dev`. Always run `.\mvnw.cmd -pl ecm-gateway-core install` (or full `.\mvnw.cmd install`) and restart `ecm-gateway-online`.
- In PowerShell, always double-quote `-D` properties containing dots (e.g. `"-Dgateway.backend=filenet"`).

## Code & Documentation Rules
- Zero Checkstyle violations (`AvoidStarImport`, `UnusedImports`, `RedundantImport`) and zero compiler warnings before finishing.
- Never use Markdown tables (`| --- |`) in any `.md` file in this repository (Eclipse Mylyn WikiText `TableBlock` crashes on them). Use bullet lists instead.
- Design for multi-pod OpenShift deployments: no unshared in-memory state for locks/sessions/pending writes; keep short-TTL caches strictly read-only and invalidatable.

## Local Dev Ports (Default)
- `https://localhost:8443`: `ecm-gateway-online` (WebDAV, REST v1, WOPI)
- `https://localhost:8444`: `ecm-admin-portal`
- `https://localhost:9200`: Docker OpenSearch (`ecm-documents` + native FileNet `fncm_*`)
- `https://localhost:5601`: Docker OpenSearch Dashboards (Keycloak OIDC SSO)
- `http://localhost:3000`: Docker Grafana / Loki proxy (Loki is proxied here, NOT `:3100`; OTLP ingest on `:4318`)
- `http://localhost:9980`: Docker Collabora Online

## Public Repository Privacy Rules
- Never commit `.env`, `.env.opensearch`, `ecm-gateway-online/.env`, `filenet.properties`, `local-repo/`, `sandbox-data/`, `sandbox-state/`, certificates/keys, personal user directory paths, or private lab hostnames/IPs.

## Project Skills (Load On-Demand)
- `.agents/skills/filenet-jace/SKILL.md`: FileNet P8 5.7 `Jace.jar` API & cache guardrails.
- `.agents/skills/loki-logs/SKILL.md`: Token-efficient log aggregation & Grafana/Loki queries.
- `.agents/skills/safe-git-push/SKILL.md`: Pre-commit verification & public-repo secret/hygiene scan.
