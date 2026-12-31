import React, { useState } from 'react';
import type { GatewayInfo, WebDavTokenResponse } from '../types';

interface DevHelpTabProps {
  info: GatewayInfo | null;
  tokenInfo: WebDavTokenResponse | null;
  loadingToken: boolean;
  onFetchToken: () => Promise<void>;
  onRevokeTokens: () => Promise<void>;
  onCopied: (message: string) => void;
}

interface UrlEntry {
  label: string;
  url: string;
  note: string;
  copyOnly?: boolean;
}

const GATEWAY_URLS: UrlEntry[] = [
  { label: 'Admin Portal & Dev Hulp', url: 'https://localhost:8444/#dev-help', note: 'Deze cockpit (HTTPS :8444)' },
  { label: 'WebDAV Ghost-token API (ecm_dav_...)', url: 'https://localhost:8444/api/v1/auth/webdav-token', note: 'Direct JSON met 51-tekens Ghost-token (na Keycloak-login)' },
  { label: 'WebDAV HTTPS Root', url: 'https://localhost:8443/', note: 'RFC 4918 / MS-WDVME / Chunked Uploads' },
  { label: 'Windows Verkenner UNC', url: '\\\\localhost@SSL@8443\\DavWWWRoot\\', note: 'Plak direct in Verkenner adresbalk', copyOnly: true },
  { label: 'WOPI / Collabora & Mapregels UI', url: 'https://localhost:8443/wopi/ui', note: 'Browser-editor, versiehistorie & mapregels' },
  { label: 'REST v1 Info', url: 'https://localhost:8443/api/v1/info', note: 'Actieve backend, principal & capabilities' },
  { label: 'REST v1 OpenAPI Spec', url: 'https://localhost:8443/api/v1/openapi.json', note: 'OpenAPI 3.0.3 JSON contract' },
  { label: 'OData v4 / MS Graph Files', url: 'https://localhost:8443/graph/v1.0/drives/default/root/children', note: 'Microsoft Graph compatibele drive API' },
  { label: 'SharePoint Compat API', url: "https://localhost:8443/_api/web/GetFolderByServerRelativeUrl('/')/Files", note: 'SharePoint 2013/2016/Online compat' },
  { label: 'Quarkus Dev UI', url: 'https://localhost:8443/q/dev-ui', note: 'Alleen in host dev-modus (quarkus:dev)' },
  { label: 'Health Readiness Probe', url: 'https://localhost:8443/q/health/ready', note: 'OpenShift/K8s readiness check' }
];

const INFRA_URLS: UrlEntry[] = [
  { label: 'Grafana / Loki Logs', url: 'http://localhost:3000', note: 'Login: admin / admin → Explore → {service_name="ecm-gateway"}' },
  { label: 'Collabora Online (CODE)', url: 'http://localhost:9980', note: 'WOPI Document Server (default compose)' },
  { label: 'OpenSearch Dashboards', url: 'https://localhost:5601', note: 'Keycloak SSO + ISVD groepen (--profile search)' },
  { label: 'OpenSearch REST API', url: 'https://localhost:9200', note: 'FileNet CPE native CBR indices (--profile search)' },
  { label: 'SonarQube Community', url: 'http://localhost:9000', note: 'Code quality & security scans (--profile quality)' },
  { label: 'Lokale PostgreSQL 16', url: 'jdbc:postgresql://localhost:5432/ecmgateway', note: 'Optionele multi-pod state DB (--profile db)', copyOnly: true }
];

export function DevHelpTab({
  info,
  tokenInfo,
  loadingToken,
  onFetchToken,
  onRevokeTokens,
  onCopied
}: DevHelpTabProps) {
  const [showRawJwt, setShowRawJwt] = useState(false);

  const userId = tokenInfo?.userId || info?.principal?.userId || 'jdoe';
  const isOidcLoggedIn = info?.principal?.authType === 'KEYCLOAK_OIDC';

  function copyText(text: string, label: string) {
    navigator.clipboard?.writeText(text);
    onCopied(`${label} gekopieerd naar klembord.`);
  }

  const davResetOneLiner = '.\\scripts\\dev.ps1 dav-reset';
  const davResetManual = [
    '# 1. Alle gemapte schijven en onzichtbare UNC WebDAV-sessies verbreken',
    'net use * /delete /y',
    '',
    '# 2. Opgeslagen localhost/127.0.0.1 referenties in Windows Referentiebeheer tonen & verwijderen',
    'cmdkey /list | Select-String "localhost|127.0.0.1"',
    '# cmdkey /delete:LegacyGeneric:target=localhost',
    '',
    '# 3. Bij hardnekkige cache / Systeemfout 67 / Fout 1219 (in Administrator PowerShell):',
    'Restart-Service WebClient -Force'
  ].join('\n');

  const netUseScript = [
    `# Veilig aankoppelen (plak het 51-tekens ecm_dav_... Ghost-token in de prompt — let op: ZONDER afsluitende /):`,
    `net use Z: https://localhost:8443 /user:${userId} * /persistent:no`,
    '',
    '# Directe omweg bij Windows WebClient cache / Systeemfout 67 op localhost (zonder Admin-rechten):',
    `net use Z: https://127.0.0.1:8443 /user:${userId} * /persistent:no`,
    '# Of in Verkenner adresbalk: \\\\127.0.0.1@SSL@8443\\DavWWWRoot\\',
    '',
    '# Tip: 2 gebruikers tegelijk testen op 1 Windows-pc (omzeilt Fout 1219):',
    `net use Y: https://localhost:8443 /user:${userId} * /persistent:no`,
    'net use Z: https://127.0.0.1:8443 /user:p8admin * /persistent:no'
  ].join('\n');

  const psApiQuickTest = [
    '[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12',
    "$base = 'https://localhost:8443'",
    "# Gebruik het korte ecm_dav_... Ghost-token voor WebDAV (of het Keycloak Bearer JWT voor REST/OData):",
    "$token = Read-Host 'Plak ECM Ghost-token (ecm_dav_...) of Bearer JWT'",
    "$h = @{ Authorization = \"Bearer $token\"; Accept = 'application/json' }",
    '',
    '# Gateway info & OData/Graph root opvragen:',
    "Invoke-RestMethod ($base + '/api/v1/info') -Headers $h",
    "(Invoke-RestMethod ($base + '/graph/v1.0/drives/default/root/children') -Headers $h).value | Format-Table name, size, lastModifiedDateTime"
  ].join('\n');

  const devCliCheatsheet = [
    '# Werkplek gezondheidscheck (Java, Docker, Jace.jar, TLS, MicroShift, poorten)',
    '.\\scripts\\dev.ps1 doctor',
    '',
    '# Dagelijkse hybride start (Docker lgtm+collabora + host gateway :8443 & portal :8444)',
    '.\\scripts\\dev.ps1 up',
    '',
    '# Volledige Docker-modus (voor collega/tester zonder Java/Maven)',
    '.\\scripts\\dev.ps1 up -Mode docker',
    '',
    '# Extra Docker profiles aanzetten (OpenSearch, SonarQube of lokale Postgres)',
    '.\\scripts\\dev.ps1 up -Profiles search,quality -NoLaunchApps',
    '.\\scripts\\dev.ps1 up -UsePostgres',
    '',
    '# Volledige kwaliteitscheck (React build + Checkstyle + Tests + SpotBugs + SBOM)',
    '.\\scripts\\dev.ps1 verify'
  ].join('\n');

  return (
    <div className="single-layout">
      {/* 1. ECM Ghost / Phantom WebDAV Token vs Bearer JWT */}
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">👻 ECM Ghost / Phantom WebDAV-token (`ecm_dav_...`)</h2>
            <div className="muted">
              Kort, herroepbaar 51-tekens app-token (256-bit, SHA-256 gehasht) speciaal voor Windows 11 Verkenner,{' '}
              <code>net use</code> en WebDAV-clients — past wél in het Windows-wachtwoordveld (i.t.t. ~1200-tekens Keycloak JWT).
            </div>
          </div>
          <div className="inline-form">
            {isOidcLoggedIn ? (
              <>
                <button
                  className="btn primary"
                  disabled={loadingToken}
                  onClick={onFetchToken}
                >
                  {loadingToken ? 'Bezig...' : '🔑 Haal Ghost-token op'}
                </button>
                <button
                  className="btn danger"
                  disabled={loadingToken}
                  onClick={onRevokeTokens}
                  title="Trekt al jouw actieve ecm_dav_... WebDAV-tokens direct in (cluster-breed)"
                >
                  🗑️ Trek mijn tokens in
                </button>
              </>
            ) : (
              <a
                href="/portal/oidc/login"
                className="btn primary"
                style={{ textDecoration: 'none' }}
              >
                🔐 Log eerst in met Keycloak/ISVD
              </a>
            )}
          </div>
        </div>

        {!isOidcLoggedIn && (
          <div className="hint-banner">
            Je bent momenteel niet ingelogd via Keycloak OIDC (huidige auth: <code>{info?.principal?.authType ?? 'onbekend'}</code>).
            Klik rechtsboven op <strong>Inloggen met Keycloak/ISVD</strong> om direct een persoonlijk <code>ecm_dav_...</code> Ghost-token op te halen.
          </div>
        )}

        {tokenInfo && (
          <div className="devhelp-token-box">
            <div className="devhelp-token-meta">
              <span>
                <strong>Gebruiker:</strong> <code>{tokenInfo.userId}</code>
              </span>
              <span>
                <strong>Type:</strong> <span className="status-pill active">{tokenInfo.tokenType || 'opaque-webdav'}</span>
              </span>
              <span>
                <strong>Lengte:</strong> <code>{tokenInfo.token.length} tekens</code>
              </span>
              {tokenInfo.expiresAt && (
                <span>
                  <strong>Geldig tot:</strong>{' '}
                  <code>{new Date(tokenInfo.expiresAt).toLocaleString('nl-NL')}</code>
                </span>
              )}
            </div>

            <div className="devhelp-token-row">
              <input
                type="text"
                readOnly
                value={tokenInfo.token}
                className="devhelp-token-input"
                onFocus={(e) => e.currentTarget.select()}
              />
              <button
                className="btn primary"
                onClick={() => copyText(tokenInfo.token, 'ECM Ghost-token (ecm_dav_...)')}
              >
                📋 Kopieer Ghost-token
              </button>
              <button
                className="btn"
                onClick={() => copyText(tokenInfo.netUseCommand, 'net use commando')}
              >
                📋 Kopieer net use
              </button>
              <button
                className="btn"
                onClick={() => copyText(tokenInfo.webdavUnc, 'Windows UNC pad')}
              >
                📋 Kopieer UNC
              </button>
            </div>

            {tokenInfo.bearerToken && (
              <div style={{ marginTop: 10 }}>
                <button
                  className="btn sm"
                  type="button"
                  onClick={() => setShowRawJwt((v) => !v)}
                >
                  {showRawJwt
                    ? '🙈 Verberg ruwe Keycloak Bearer JWT'
                    : '🔍 Toon ook ruwe Keycloak Bearer JWT (alleen voor REST/OData/Graph)'}
                </button>
                {showRawJwt && (
                  <div style={{ marginTop: 8 }}>
                    <div className="muted" style={{ marginBottom: 4 }}>
                      Ruwe Keycloak Access Token ({tokenInfo.bearerToken.length} tekens) — werkt voor{' '}
                      <code>/api/v1/*</code>, <code>/graph/v1.0/*</code> en <code>/_api/web/*</code>, maar is te lang voor Windows Verkenner.
                    </div>
                    <textarea
                      readOnly
                      rows={3}
                      value={tokenInfo.bearerToken}
                      style={{ width: '100%', fontFamily: 'monospace', fontSize: 11 }}
                    />
                    <button
                      className="btn sm"
                      style={{ marginTop: 4 }}
                      onClick={() => copyText(tokenInfo.bearerToken || '', 'Keycloak Bearer JWT')}
                    >
                      📋 Kopieer Bearer JWT
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      {/* 2. All Local URLs Directory */}
      <div className="devhelp-grid">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">🌐 ECM Gateway &amp; Portal URL&apos;s</h3>
            <span className="muted">HTTPS-only op localhost</span>
          </div>
          <div className="url-list">
            {GATEWAY_URLS.map((entry) => (
              <div className="url-row" key={entry.label}>
                <div className="url-info">
                  <div className="url-label">{entry.label}</div>
                  {entry.copyOnly ? (
                    <code className="url-link">{entry.url}</code>
                  ) : (
                    <a className="url-link" href={entry.url} target="_blank" rel="noreferrer">
                      {entry.url} ↗
                    </a>
                  )}
                  <div className="muted">{entry.note}</div>
                </div>
                <button
                  className="btn sm"
                  onClick={() => copyText(entry.url, entry.label)}
                  title="Kopieer URL"
                >
                  📋
                </button>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">🐳 Docker Infra &amp; Dev Tools</h3>
            <span className="muted">Gebonden op 127.0.0.1</span>
          </div>
          <div className="url-list">
            {INFRA_URLS.map((entry) => (
              <div className="url-row" key={entry.label}>
                <div className="url-info">
                  <div className="url-label">{entry.label}</div>
                  {entry.copyOnly ? (
                    <code className="url-link">{entry.url}</code>
                  ) : (
                    <a className="url-link" href={entry.url} target="_blank" rel="noreferrer">
                      {entry.url} ↗
                    </a>
                  )}
                  <div className="muted">{entry.note}</div>
                </div>
                <button
                  className="btn sm"
                  onClick={() => copyText(entry.url, entry.label)}
                  title="Kopieer adres"
                >
                  📋
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* 3. Windows WebDAV Cleanup & Quick Mount Cheatsheet */}
      <div className="devhelp-grid" style={{ marginTop: 12 }}>
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">🧹 Windows WebDAV-verwijzingen &amp; cache opschonen</h3>
            <button
              className="btn primary sm"
              onClick={() => copyText(davResetOneLiner, 'dev.ps1 dav-reset')}
            >
              📋 Kopieer 1-liner
            </button>
          </div>
          <div className="muted" style={{ marginBottom: 6 }}>
            Snelste manier vanuit de repo-root (schoont <code>net use</code>, <code>cmdkey</code> én herstart <code>WebClient</code> indien Admin):
          </div>
          <pre className="code-block">{davResetOneLiner}</pre>

          <div className="card-header" style={{ marginTop: 12, marginBottom: 6 }}>
            <strong style={{ fontSize: 12 }}>Handmatige PowerShell-stappen (zonder reboot):</strong>
            <button
              className="btn sm"
              onClick={() => copyText(davResetManual, 'Handmatige WebDAV reset')}
            >
              📋 Kopieer
            </button>
          </div>
          <pre className="code-block">{davResetManual}</pre>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">💾 WebDAV koppelen met Ghost-token (`net use`)</h3>
            <button
              className="btn sm"
              onClick={() => copyText(netUseScript, 'net use commando')}
            >
              📋 Kopieer
            </button>
          </div>
          <div className="muted" style={{ marginBottom: 6 }}>
            Gebruik het korte <code>ecm_dav_...</code> Ghost-token als wachtwoord — werkt direct met Windows 11 Verkenner zonder afkapping.
          </div>
          <pre className="code-block">{netUseScript}</pre>

          <div className="card-header" style={{ marginTop: 12, marginBottom: 6 }}>
            <strong style={{ fontSize: 12 }}>PowerShell 5.1 snelle REST / OData test:</strong>
            <button
              className="btn sm"
              onClick={() => copyText(psApiQuickTest, 'PowerShell API test')}
            >
              📋 Kopieer
            </button>
          </div>
          <pre className="code-block">{psApiQuickTest}</pre>
        </div>
      </div>

      {/* 4. Central dev.ps1 CLI Cheatsheet */}
      <div className="card" style={{ marginTop: 12 }}>
        <div className="card-header">
          <h3 className="card-title">⚡ Dagelijkse Developer CLI (`scripts/dev.ps1`)</h3>
          <button
            className="btn sm"
            onClick={() => copyText(devCliCheatsheet, 'dev.ps1 cheatsheet')}
          >
            📋 Kopieer
          </button>
        </div>
        <pre className="code-block">{devCliCheatsheet}</pre>
      </div>
    </div>
  );
}
