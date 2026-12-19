# Security Architectuur & Hardening (`nl.ecm.gateway`)

Dit document beschrijft de security-maatregelen, risicobeheersing en monitoring/signalering van de **ECM Gateway** voor inzet in enterprise-omgevingen.

---

## 1. Fail-Fast Production Security Posture
In productie (`LaunchMode.NORMAL`) valideert [SecurityPostureValidator.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/security/SecurityPostureValidator.java) bij opstarten automatisch de configuratie en **weigert de applicatie op te starten** als een van de volgende onveilige dev-instellingen actief is:
- `gateway.security.require-https=false` (plain HTTP toegestaan)
- `gateway.webdav.auth-mode=service-account` (zonder per-user passthrough authenticatie)
- `wopi.auth-mode=dev-users` of `hybrid` (dev-persona's actief buiten development)
- `wopi.oidc-disable-ssl-verification=true` (TLS-certificaatcontrole uitgeschakeld)
- Zwak of ontbrekend `wopi.token-secret` (< 32 tekens of dev-default)

## 2. Transport, Headers & Anti-Spoofing
- **HTTPS-afdwinging ([TransportSecurityFilter.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/security/TransportSecurityFilter.java)):** weigert plain HTTP met `426 Upgrade Required` zodra `gateway.security.require-https=true`.
- **Proxy Header Anti-Spoofing:** `gateway.security.trust-forwarded-headers=false` als veilige default — `X-Forwarded-Proto` en `X-Forwarded-For` worden pas vertrouwd wanneer dit expliciet is aangezet achter een vertrouwde TLS-proxy of OpenShift/MicroShift Route.
- **Standaard HTTP Security Headers:**
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (over HTTPS)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Referrer-Policy: no-referrer`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - Strikte `Content-Security-Policy` op `/wopi/ui`, `/wopi/edit/:fileId` (`frame-src` + `form-action` beperkt tot de vertrouwde Collabora-origin) en WebDAV HTML-mapoverzichten (`default-src 'none'`).

## 3. Bescherming tegen XSS, URL Fragments, Open Redirects & CSRF
- **Stored XSS & Download-Sandboxing ([GetHandler.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/protocol/webdav/rfc4918/GetHandler.java), [WopiUiPage.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/protocol/wopi/WopiUiPage.java)):**
  - Alle paden, bestandsnamen en metadata worden HTML- en JS-escaped (incl. `<`, `>`, `/` tegen `</script>`-injectie).
  - Actieve web-bestanden (`.html`, `.htm`, `.xhtml`, `.svg`, `.js`, `.mjs`) worden bij WebDAV `GET` altijd geforceerd met `Content-Disposition: attachment` + `Content-Security-Policy: sandbox` zodat geüploade bestanden nooit script kunnen uitvoeren onder de gateway-origin.
- **URL Fragment- & Null-Byte-blokkade ([DavPath.java](ecm-gateway-core/src/main/java/nl/ecm/gateway/core/domain/DavPath.java), [DavContext.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/protocol/webdav/DavContext.java), [TransportSecurityFilter.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/security/TransportSecurityFilter.java)):**
  - Unencoded `#`-fragmenten en `%00` null-bytes worden geweigerd op request-URI's, WebDAV `Destination`-headers en OIDC `redirect_uri`-configuraties (RFC 6749 §3.1.2).
  - Cross-origin WebDAV `Destination`-headers (afwijkende host/poort) worden geblokkeerd (over zowel HTTP/1.1 `Host` als HTTP/2 `:authority`).
- **Open Redirect Preventie ([RedirectUrlValidator.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/security/RedirectUrlValidator.java)):**
  - Blokkeert `javascript:`, `data:`, userinfo (`user@host`), backslashes, `#`-fragmenten, protocol-relatieve (`//evil.com`) en cross-origin redirects bij zowel OIDC login/logout als Collabora's client-side `formAction`.
- **CSRF-bescherming:**
  - Same-origin `Origin`/`Referer`-validatie op alle state-changing browser `POST`-endpoints (`/wopi/folder/policy`, `/wopi/folder/create`, `/wopi/token`) plus `HttpOnly` + `SameSite=Lax` + `Secure` (over HTTPS) OIDC-sessiecookies.
- **Cryptografische JWT-verificatie ([JwksJwtVerifier.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/security/oidc/JwksJwtVerifier.java)):**
  - Verifieert RS256/RS384/RS512 handtekeningen tegen Keycloak JWKS, valideert `exp`/`nbf`/`iss`, en weigert `alg=none` en symmetrische downgrade-aanvallen.
- **XXE-bescherming:**
  - Alle XML-parsers (`XmlUtil`, `WopiDiscoveryClient`, `MdtoXmlSidecarParser`) schakelen `DOCTYPE`, externe entiteiten en XInclude volledig uit.

## 4. Rate Limiting, DoS-bescherming & Signalering (Grafana / Loki)
- **Per-IP Rate Limiting ([RateLimitAndAbuseFilter.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/security/RateLimitAndAbuseFilter.java)):**
  - Standaard `300 req/min` algemeen (`gateway.security.rate-limit-requests-per-minute`) en `30 req/min` op auth/token/policy-endpoints (`gateway.security.rate-limit-auth-requests-per-minute`) → `429 Too Many Requests` + `Retry-After`.
- **WebDAV DoS-begrenzing:**
  - Max `256 KB` voor gebufferde WebDAV XML-bodies (`413 Payload Too Large`), terwijl `PUT`-uploads gestreamd worden tot 500 MB.
  - `PROPFIND Depth: infinity` staat standaard uit (`403 propfind-finite-depth`), met een bovengrens van `1.000` entries per `PROPFIND`.
- **Gestructureerde `SECURITY_ALERT`-signalering ([SecurityAlertEmitter.java](ecm-gateway-online/src/main/java/nl/ecm/gateway/security/SecurityAlertEmitter.java)):**
  - Dedicated logger `nl.ecm.gateway.SECURITY` + OpenTelemetry span events met `gateway.alert`, `gateway.severity`, `gateway.remote_ip`, `gateway.user`, `gateway.method` en `gateway.path`.
  - Detecteert automatisch `AUTH_FAILURE_SPIKE` (≥ 10× `401`/`403` binnen 60s vanaf één IP), `RATE_LIMIT_EXCEEDED`, `URL_FRAGMENT_REJECTED`, `OPEN_REDIRECT_BLOCKED`, `CROSS_ORIGIN_DESTINATION_BLOCKED`, `CSRF_ORIGIN_MISMATCH`, `XML_BODY_TOO_LARGE`, `PATH_TRAVERSAL_ATTEMPT` en `PROPFIND_LIMIT_EXCEEDED`.

### Grafana / Loki Alert-queries (LogQL)
```logql
# 1. Alle HIGH/CRITICAL security alerts (open redirect, CSRF, brute-force spike, traversal)
{service_name="ecm-gateway"} |= "SECURITY_ALERT" |~ "severity=(HIGH|CRITICAL)"

# 2. Rate-limit overschrijdingen (429 burst / client loop)
sum by (gateway_remote_ip) (count_over_time({service_name="ecm-gateway"} |= "type=RATE_LIMIT_EXCEEDED" [5m])) > 0

# 3. Brute-force / 401-403 pieken per IP
sum by (gateway_remote_ip) (count_over_time({service_name="ecm-gateway"} |~ " -> (401|403) " [1m])) >= 10
```

## 5. Repository- & Secret-hygiëne
- Gevoelige bestanden (`.env`, `filenet.properties`, `local-repo/`, `sandbox-data/`) staan in [.gitignore](.gitignore).
- `GatewayWireTapFilter` redigeert automatisch `Authorization`, `Cookie`, `Set-Cookie` en `access_token` query-parameters vóór export naar Loki.
- Zie [SecurityHardeningTest.java](ecm-gateway-online/src/test/java/nl/ecm/gateway/SecurityHardeningTest.java) voor geautomatiseerde regressietests op alle bovenstaande maatregelen.
