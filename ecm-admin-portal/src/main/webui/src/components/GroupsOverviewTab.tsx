import React, { useEffect, useState } from 'react';
import { api } from '../api';
import type {
  DepartmentScope,
  DirectoryGroup,
  DirectoryGroupsResponse,
  SubtreeScanResponse
} from '../types';

type GroupFilter = 'ALL' | 'ACTIVE' | 'UNMAPPED' | 'CONFIG_ONLY';

interface Props {
  activeScope: DepartmentScope | null;
  subtreeRoot: string;
  initialData: DirectoryGroupsResponse | null;
  nativeSourceOfTruth?: boolean;
  subtreeScan?: SubtreeScanResponse | null;
  scanningSubtree?: boolean;
  onScanSubtree?: () => Promise<void>;
  onOpenRole: (roleId: string) => void;
  onOpenFolder: (path: string) => void;
  onAssignToFolder: (groupName: string) => void;
  onHighlightGroupInTree: (group: DirectoryGroup) => void;
  onSimulateGroup: (group: DirectoryGroup) => void;
  onOpenScopes: () => void;
  onOpenGovernance: () => void;
}

const PAGE_SIZE = 50;

export function GroupsOverviewTab({
  activeScope,
  subtreeRoot,
  initialData,
  nativeSourceOfTruth = false,
  subtreeScan,
  scanningSubtree = false,
  onScanSubtree,
  onOpenRole,
  onOpenFolder,
  onAssignToFolder,
  onHighlightGroupInTree,
  onSimulateGroup,
  onOpenScopes,
  onOpenGovernance
}: Props) {
  const [filter, setFilter] = useState<GroupFilter>('ALL');
  const [search, setSearch] = useState('');
  const [onlySubtreeUsed, setOnlySubtreeUsed] = useState(false);
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<DirectoryGroupsResponse | null>(initialData);
  const [loading, setLoading] = useState(false);

  const effectiveRoot = activeScope?.rootPath || subtreeRoot || '/';
  const prefixes = activeScope?.groupPrefixes;

  async function fetchPage(nextOffset = offset) {
    try {
      setLoading(true);
      const res = await api.getDirectoryGroups({
        q: search,
        rootPath: effectiveRoot,
        prefixes,
        status: filter,
        onlySubtreeUsed,
        offset: nextOffset,
        limit: PAGE_SIZE
      });
      setData(res);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setOffset(0);
    const timer = window.setTimeout(() => {
      fetchPage(0);
    }, search.trim() ? 220 : 10);
    return () => window.clearTimeout(timer);
  }, [search, filter, onlySubtreeUsed, effectiveRoot, prefixes?.join(',')]);

  const list = data?.groups || [];
  const totalMatching = data?.totalBeforePagination ?? list.length;

  return (
    <div className="single-layout">
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">👥 Groepen-overzicht (Enterprise · Server-side zoeken &amp; paginering)</h2>
            <div className="muted">
              {data?.directoryConnected ? (
                <>
                  Live verbonden met <strong>{data.directoryRealm || 'LDAP'}</strong> ({data.backend}) ·
                  Subtree: <code>{effectiveRoot}</code>
                  {activeScope && (
                    <>
                      {' '}· Scope: <strong>{activeScope.label}</strong>
                      {activeScope.groupPrefixes.length > 0 && (
                        <> (prefixes: <code>{activeScope.groupPrefixes.join(', ')}</code>)</>
                      )}
                    </>
                  )}
                </>
              ) : (
                <>
                  Overzicht uit rollen-catalogus &amp; map-ACLs (backend: <strong>{data?.backend || '...'}</strong>)
                </>
              )}
            </div>
          </div>
          <div className="inline-form">
            {nativeSourceOfTruth && onScanSubtree && (
              <button
                className="btn primary sm"
                onClick={onScanSubtree}
                disabled={scanningSubtree}
                title="Haalt on-demand via één FileNet INSUBFOLDER-query live op welke mappen elke groep direct gebruikt"
              >
                {scanningSubtree ? '⏳ FileNet scannen...' : '🔎 Scan subtree in FileNet'}
              </button>
            )}
            <button className="btn sm" onClick={onOpenScopes}>
              🏢 Afdelings-scopes
            </button>
            <button className="btn sm" onClick={onOpenGovernance}>
              🛠️ Vervang groep / Audit
            </button>
            <button className="btn sm" onClick={() => fetchPage(offset)} disabled={loading}>
              {loading ? 'Laden...' : '↻ Vernieuw'}
            </button>
          </div>
        </div>

        {/* KPI summary */}
        <div className="kpi-grid">
          <div className="kpi-card">
            <div className="kpi-value">{data?.totalGroups ?? 0}</div>
            <div className="kpi-label">Groepen binnen huidige scope</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-value" style={{ color: '#059669' }}>
              {data?.activeGroups ?? 0}
            </div>
            <div className="kpi-label">✅ Actief gekoppeld (rol of map)</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-value" style={{ color: '#2563eb' }}>
              {data?.subtreeUsedGroups ?? 0}
            </div>
            <div className="kpi-label">📌 Gebruikt op {effectiveRoot}</div>
          </div>
          <div className="kpi-card">
            <div className="kpi-value" style={{ color: '#d97706' }}>
              {data?.unmappedGroups ?? 0}
            </div>
            <div className="kpi-label">⚠️ Ongekoppeld in ISVD / JWT</div>
          </div>
        </div>

        {/* Server-side Search + Filter controls */}
        <div className="inline-form" style={{ marginBottom: 12, justifyContent: 'space-between' }}>
          <div className="inline-form">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Server-side zoeken op groepsnaam, DN of rol (2.000+ groepen)..."
              style={{ width: 340, maxWidth: '100%' }}
            />
            <label className="inline-form" style={{ cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={onlySubtreeUsed}
                onChange={(e) => setOnlySubtreeUsed(e.target.checked)}
              />
              <span>📌 Alleen actief op subtree <code>{effectiveRoot}</code></span>
            </label>
          </div>

          <div className="segmented light">
            <button className={filter === 'ALL' ? 'active' : ''} onClick={() => setFilter('ALL')}>
              Alle ({data?.totalGroups ?? 0})
            </button>
            <button className={filter === 'ACTIVE' ? 'active' : ''} onClick={() => setFilter('ACTIVE')}>
              ✅ Actief ({data?.activeGroups ?? 0})
            </button>
            <button className={filter === 'UNMAPPED' ? 'active' : ''} onClick={() => setFilter('UNMAPPED')}>
              ⚠️ Ongekoppeld ({data?.unmappedGroups ?? 0})
            </button>
            <button className={filter === 'CONFIG_ONLY' ? 'active' : ''} onClick={() => setFilter('CONFIG_ONLY')}>
              📋 Alleen config ({data?.configOnlyGroups ?? 0})
            </button>
          </div>
        </div>

        <table className="compact-table">
          <thead>
            <tr>
              <th>Groep &amp; Bron</th>
              <th>Status</th>
              <th>Gekoppelde Rollen</th>
              <th>Actief op Mappen (ACL)</th>
              <th>DLP Limiet</th>
              <th style={{ width: 225 }}>Acties</th>
            </tr>
          </thead>
          <tbody>
            {list.map((g) => (
              <tr key={g.shortName}>
                <td>
                  <div style={{ fontWeight: 700 }}>
                    👥 {g.shortName}{' '}
                    {g.usedInSubtree && (
                      <span className="picker-badge" style={{ background: '#dbeafe', color: '#1d4ed8' }}>
                        📌 Subtree
                      </span>
                    )}
                  </div>
                  {g.distinguishedName && (
                    <div className="muted" style={{ fontSize: 11, fontFamily: 'monospace' }}>
                      {g.distinguishedName}
                    </div>
                  )}
                  <div style={{ marginTop: 3 }}>
                    {g.sources.map((s) => (
                      <span key={s} className={`source-chip ${s === 'FILENET_ISVD' ? 'ldap' : ''}`}>
                        {formatSource(s)}
                      </span>
                    ))}
                  </div>
                </td>
                <td>
                  {g.status === 'ACTIVE' && <span className="status-pill active">✅ Actief</span>}
                  {g.status === 'UNMAPPED' && (
                    <span className="status-pill unmapped">⚠️ Ongekoppeld</span>
                  )}
                  {g.status === 'CONFIG_ONLY' && (
                    <span className="status-pill config-only">📋 Alleen config</span>
                  )}
                </td>
                <td>
                  {g.boundRoles.length === 0 ? (
                    <span className="muted">Geen rol-koppeling</span>
                  ) : (
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                      {g.boundRoles.map((r) => (
                        <span
                          key={r.roleId}
                          className="role-pill"
                          style={{ background: r.color, cursor: 'pointer' }}
                          onClick={() => onOpenRole(r.roleId)}
                        >
                          {r.symbol} {r.label}
                        </span>
                      ))}
                    </div>
                  )}
                </td>
                <td>
                  {(() => {
                    const scannedPaths = subtreeScan?.groupUsage
                      ? Object.entries(subtreeScan.groupUsage)
                          .filter(([k]) => k.toLowerCase() === g.shortName.toLowerCase())
                          .flatMap(([, paths]) => paths)
                      : [];
                    if (scannedPaths.length > 0) {
                      return (
                        <div>
                          {scannedPaths.map((p) => (
                            <button
                              key={`scan-${p}`}
                              className="path-chip"
                              onClick={() => onOpenFolder(p)}
                              title={`Live FileNet CPE directe toegang op ${p}`}
                            >
                              <span>🏛️</span>
                              <span>{p}</span>
                            </button>
                          ))}
                        </div>
                      );
                    }
                    if (g.aclPaths.length === 0) {
                      return (
                        <span className="muted">
                          {nativeSourceOfTruth && !subtreeScan
                            ? 'Klik op "Scan subtree" voor live CPE-mappen'
                            : 'Geen directe map-ACLs'}
                        </span>
                      );
                    }
                    return (
                      <div>
                        {g.aclPaths.map((a, idx) => (
                          <button
                            key={`${a.path}-${idx}`}
                            className="path-chip"
                            onClick={() => onOpenFolder(a.path)}
                            title={`Open rechten voor ${a.path} (${a.roleLabel})`}
                          >
                            <span style={{ color: a.roleColor }}>{a.roleSymbol}</span>
                            <span>{a.path}</span>
                            {a.explicitDeny.length > 0 && (
                              <span style={{ color: '#dc2626' }}>⛔{a.explicitDeny.length}</span>
                            )}
                          </button>
                        ))}
                      </div>
                    );
                  })()}
                </td>
                <td>
                  {g.effectiveDownloadLimitPerMin > 0 ? (
                    <strong>⬇️ {g.effectiveDownloadLimitPerMin}/min</strong>
                  ) : (
                    <span className="muted">⛔ 0/min</span>
                  )}
                </td>
                <td>
          <div className="inline-form">
            <button
              className="btn sm"
              onClick={() => onSimulateGroup(g)}
              title="Simuleer effectieve rechten van deze groep"
            >
              🔍 Test
            </button>
            {(() => {
              const scannedPaths = subtreeScan?.groupUsage
                ? Object.entries(subtreeScan.groupUsage)
                    .filter(([k]) => k.toLowerCase() === g.shortName.toLowerCase())
                    .flatMap(([, paths]) => paths)
                : [];
              const mergedPaths = scannedPaths.length > 0 ? scannedPaths : g.aclPaths.map((a) => a.path);
              return mergedPaths.length > 0 ? (
                <button
                  className="btn sm"
                  onClick={() =>
                    onHighlightGroupInTree({
                      ...g,
                      aclPaths: mergedPaths.map((p) => ({
                        path: p,
                        roleId: 'filenet',
                        roleLabel: 'FileNet CPE',
                        roleSymbol: '🏛️',
                        roleColor: '#2563eb',
                        explicitDeny: []
                      }))
                    })
                  }
                  title="Toon in de mappenboom waar deze groep toegang heeft"
                >
                  📍 Boom
                </button>
              ) : null;
            })()}
            <button
              className="btn primary sm"
              onClick={() => onAssignToFolder(g.shortName)}
              title="Ken deze groep toe aan de geselecteerde map"
            >
              + Map
            </button>
          </div>
                </td>
              </tr>
            ))}
            {list.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  {loading ? 'Zoeken in directory...' : 'Geen groepen gevonden voor dit filter.'}
                </td>
              </tr>
            )}
          </tbody>
        </table>

        {/* Server-side Pagination bar */}
        <div
          className="inline-form"
          style={{ marginTop: 10, justifyContent: 'space-between', paddingTop: 8, borderTop: '1px solid var(--border)' }}
        >
          <span className="muted">
            Toont {list.length === 0 ? 0 : offset + 1}–{offset + list.length} van{' '}
            <strong>{totalMatching}</strong> groepen (max {PAGE_SIZE} per pagina)
          </span>
          <div className="inline-form">
            <button
              className="btn sm"
              disabled={offset === 0 || loading}
              onClick={() => {
                const prev = Math.max(0, offset - PAGE_SIZE);
                setOffset(prev);
                fetchPage(prev);
              }}
            >
              ← Vorige
            </button>
            <button
              className="btn sm"
              disabled={!data?.hasMore || loading}
              onClick={() => {
                const next = offset + PAGE_SIZE;
                setOffset(next);
                fetchPage(next);
              }}
            >
              Volgende →
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function formatSource(source: string): string {
  switch (source) {
    case 'FILENET_ISVD':
      return 'ISVD / FileNet';
    case 'ROLE_BINDING':
      return 'Rol-catalogus';
    case 'NODE_ACL':
      return 'Map-ACL';
    case 'CURRENT_USER_JWT':
      return 'Keycloak JWT';
    default:
      return source;
  }
}
