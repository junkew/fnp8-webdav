---
name: loki-logs
description: >-
  Token-efficient log analysis for ecm-gateway-online, WebDAV bulk uploads,
  Grafana/Loki (:3000), and OpenSearch index checks. Activate when asked to
  inspect or analyze gateway logs or performance.
---

# Token-Efficient Log & Performance Analysis

Never read or print hundreds of raw log lines directly into context. Always aggregate first with PowerShell or Loki queries and inspect only outliers/errors.

## 1. Live Gateway Log Format
- Log pattern: `HH:mm:ss.SSS LEVEL [cat] (thread) [ip=... client=... method=... status=... ms=...] msg`
- Note: Quarkus virtual threads log empty parentheses `()`. Always match thread names with `\(([^\)]*)\)` (never `+`).
- Summarize in PowerShell by:
  - Total wall time vs. sum of request durations
  - Group by HTTP method (`count`, `total_s`, `avg`, `p50`, `p95`, `max`)
  - Group by `method + status`
  - Deduplicated `WARN`/`ERROR` counts
  - Single sample file sequence (e.g., 1 uploaded document) to spot redundant roundtrips

## 2. Querying Grafana / Loki (`http://localhost:3000`)
- Loki runs inside the `fnp8-webdav-lgtm` Docker container and is accessed via Grafana's datasource proxy on port `3000` (Basic `admin:admin`), NOT port `3100`:
  ```powershell
  $auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("admin:admin"))
  $h = @{ Authorization = "Basic $auth" }
  $ds = Invoke-RestMethod "http://localhost:3000/api/datasources" -Headers $h | Where-Object type -eq 'loki'
  $uid = $ds.uid
  $end = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() * 1000000000L
  $start = ([DateTimeOffset]::UtcNow.AddMinutes(-10)).ToUnixTimeSeconds() * 1000000000L
  $q = [uri]::EscapeDataString('{service_name="ecm-gateway"}')
  Invoke-RestMethod "http://localhost:3000/api/datasources/proxy/uid/$uid/loki/api/v1/query_range?query=$q&start=$start&end=$end&limit=200" -Headers $h
  ```

## 3. Quick OpenSearch Index Check
- Read `OPENSEARCH_ADMIN_PASSWORD` from local `.env.opensearch` (never echo it) and query `https://localhost:9200/_cat/indices/ecm-documents,fncm_*?v&s=index`.
