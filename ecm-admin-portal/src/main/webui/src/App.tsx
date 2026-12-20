import React, { useEffect, useMemo, useState } from 'react';
import { api } from './api';
import type {
  AclAssignment,
  CapabilityGroupDef,
  CapabilityScope,
  EffectivePermissions,
  GatewayInfo,
  NodeAclResponse,
  RoleDefinition,
  SearchResult,
  TargetFilter,
  TreeNode,
  UserFavorite,
  UserSubscription,
  ViewDensity
} from './types';

type ActiveTab = 'acl' | 'roles' | 'userstate';

export function App() {
  const [tab, setTab] = useState<ActiveTab>('acl');
  const [density, setDensity] = useState<ViewDensity>('groups');
  const [targetFilter, setTargetFilter] = useState<TargetFilter>('all');

  const [info, setInfo] = useState<GatewayInfo | null>(null);
  const [devUser, setDevUser] = useState('');
  const [groups, setGroups] = useState<CapabilityGroupDef[]>([]);
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [tree, setTree] = useState<TreeNode | null>(null);
  const [selectedPath, setSelectedPath] = useState('/');
  const [acl, setAcl] = useState<NodeAclResponse | null>(null);
  const [inheritDraft, setInheritDraft] = useState(false);
  const [localDraft, setLocalDraft] = useState<AclAssignment[]>([]);
  const [inspectedRoleId, setInspectedRoleId] = useState<string>('editor');

  // New assignment form
  const [newGrantee, setNewGrantee] = useState('CN=FN_Editors,OU=Groups,O=ISVD');
  const [newGranteeType, setNewGranteeType] = useState<'GROUP' | 'USER'>('GROUP');
  const [newRoleId, setNewRoleId] = useState('editor');
  const [newDenyCap, setNewDenyCap] = useState('');

  // Quick create folder
  const [newFolderName, setNewFolderName] = useState('');

  // Role editor state
  const [editingRole, setEditingRole] = useState<RoleDefinition | null>(null);

  // Favorites & Subscriptions
  const [favorites, setFavorites] = useState<UserFavorite[]>([]);
  const [subscriptions, setSubscriptions] = useState<UserSubscription[]>([]);

  // Simulator modal
  const [simOpen, setSimOpen] = useState(false);
  const [simUserId, setSimUserId] = useState('zoeker');
  const [simGroupsText, setSimGroupsText] = useState('CN=GRP_KCC_Frontoffice,OU=Groups,O=ISVD');
  const [simResult, setSimResult] = useState<EffectivePermissions | null>(null);

  // Instant server-side search
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResult, setSearchResult] = useState<SearchResult | null>(null);
  const [searching, setSearching] = useState(false);

  // Passwordless WebDAV OIDC token modal
  const [webdavTokenInfo, setWebdavTokenInfo] = useState<{
    userId: string;
    token: string;
    webdavUnc: string;
    netUseCommand: string;
  } | null>(null);

  // Feedback
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const rolesById = useMemo(() => {
    const map: Record<string, RoleDefinition> = {};
    roles.forEach((r) => {
      map[r.roleId] = r;
    });
    return map;
  }, [roles]);

  async function refreshAll(pathToLoad = selectedPath) {
    try {
      setError(null);
      const [infoRes, capRes, rolesRes, treeRes, favRes, subRes] = await Promise.all([
        api.getInfo(),
        api.getCapabilities(),
        api.getRoles(),
        api.getTree('/', 5),
        api.getFavorites(),
        api.getSubscriptions()
      ]);
      setInfo(infoRes);
      setGroups(capRes.groups);
      setRoles(rolesRes.roles);
      setTree(treeRes);
      setFavorites(favRes.favorites);
      setSubscriptions(subRes.subscriptions);
      if (!editingRole && rolesRes.roles.length > 0) {
        setEditingRole(rolesRes.roles[0]);
      }
      await loadAcl(pathToLoad);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function loadAcl(path: string) {
    try {
      const res = await api.getAcl(path);
      setAcl(res);
      setInheritDraft(res.inheritFromParent);
      setLocalDraft(res.localAssignments);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  useEffect(() => {
    api.setDevUser(devUser);
    refreshAll(selectedPath);
  }, [devUser]);

  function selectFolder(path: string) {
    setSelectedPath(path);
    loadAcl(path);
  }

  function addAssignmentToDraft() {
    if (!newGrantee.trim()) return;
    const entry: AclAssignment = {
      grantee: newGrantee.trim(),
      granteeType: newGranteeType,
      roleId: newRoleId,
      extraAllow: [],
      explicitDeny: newDenyCap ? [newDenyCap] : []
    };
    setLocalDraft((prev) => [...prev, entry]);
    setNewDenyCap('');
  }

  function removeDraftAssignment(index: number) {
    setLocalDraft((prev) => prev.filter((_, i) => i !== index));
  }

  async function persistAcl(syncNative = false) {
    try {
      setError(null);
      setNotice(null);
      await api.saveAcl(selectedPath, inheritDraft, localDraft, syncNative);
      setNotice(
        syncNative
          ? `Rechten op '${selectedPath}' opgeslagen én gesynchroniseerd naar FileNet CPE.`
          : `Rechten op '${selectedPath}' opgeslagen in ${info?.stateBackend ?? 'state store'}.`
      );
      await refreshAll(selectedPath);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleCreateFolder() {
    if (!newFolderName.trim()) return;
    try {
      setError(null);
      await api.createFolder(selectedPath, newFolderName.trim());
      setNewFolderName('');
      setNotice('Map aangemaakt.');
      await refreshAll(selectedPath);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handlePinFavorite() {
    try {
      setError(null);
      await api.addFavorite(selectedPath);
      setNotice(`'${selectedPath}' toegevoegd aan favorieten (${info?.stateBackend}).`);
      const favRes = await api.getFavorites();
      setFavorites(favRes.favorites);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleSubscribe() {
    try {
      setError(null);
      await api.addSubscription(selectedPath);
      setNotice(`Geabonneerd op meldingen voor '${selectedPath}'.`);
      const subRes = await api.getSubscriptions();
      setSubscriptions(subRes.subscriptions);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleSaveRole() {
    if (!editingRole) return;
    try {
      setError(null);
      await api.saveRole(editingRole);
      setNotice(`Rol '${editingRole.label}' (${editingRole.roleId}) opgeslagen zonder code-release.`);
      await refreshAll(selectedPath);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleResetRoles() {
    try {
      setError(null);
      const res = await api.resetRoles();
      setRoles(res.roles);
      if (res.roles.length > 0) setEditingRole(res.roles[0]);
      setNotice('Standaard 8-rollen Separation-of-Duties catalogus hersteld.');
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  function createBlankRole() {
    const id = `custom_role_${roles.length + 1}`;
    setEditingRole({
      roleId: id,
      label: 'Nieuwe maatwerkrol',
      shortCode: 'CUSTOM',
      symbol: '🔹',
      color: '#0d9488',
      description: 'Eigen configureerbare rol.',
      platformRole: false,
      boundGroups: ['CN=GRP_Custom,OU=Groups,O=ISVD'],
      contentDownloadRateLimitPerMin: 60,
      capabilities: { NODE_VIEW_META: 'BOTH' }
    });
  }

  function updateRoleCapability(capId: string, scope: CapabilityScope) {
    if (!editingRole) return;
    const next = { ...editingRole.capabilities };
    if (scope === 'NONE') {
      delete next[capId];
    } else {
      next[capId] = scope;
    }
    setEditingRole({ ...editingRole, capabilities: next });
  }

  async function runSimulation() {
    try {
      setError(null);
      const groupList = simGroupsText
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.simulateAcl({
        path: selectedPath,
        userId: simUserId.trim() || 'testuser',
        roles: [],
        groups: groupList
      });
      setSimResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  function applyPersonaToSimulator(personaId: string) {
    const found = info?.devPersonas?.find((p) => p.userId === personaId);
    if (!found) return;
    setSimUserId(found.userId);
    setSimGroupsText(found.groups.join(', '));
  }

  async function handleSearch(e?: React.FormEvent) {
    if (e) e.preventDefault();
    const q = searchQuery.trim();
    if (!q) {
      setSearchResult(null);
      return;
    }
    try {
      setSearching(true);
      setError(null);
      const res = await api.search(q, '/', 'all', 50);
      setSearchResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSearching(false);
    }
  }

  function renderTree(node: TreeNode, depth = 0): React.ReactNode {
    const isSel = node.path === selectedPath;
    return (
      <div key={node.path}>
        <div
          className={`tree-row ${isSel ? 'selected' : ''}`}
          style={{ paddingLeft: `${8 + depth * 14}px` }}
          onClick={() => selectFolder(node.path)}
          title={node.policySummary || node.path}
        >
          <span className="tree-name">
            <span>{node.policyRestricted ? '🔒' : '📁'}</span>
            <span>{node.name === '/' ? '/ (Root)' : node.name}</span>
            <span className="muted" style={{ fontSize: 10 }}>
              {node.aclSummary.inheritFromParent ? '🔗' : '✂️'}
            </span>
          </span>
          <span className="mini-badges">
            {node.aclSummary.roleBadges.slice(0, 4).map((b) => (
              <span
                key={b.roleId}
                className="mini-dot"
                style={{ background: b.color }}
                title={`${b.symbol} ${b.label}`}
              >
                {b.symbol}
              </span>
            ))}
          </span>
        </div>
        {node.children.map((child) => renderTree(child, depth + 1))}
      </div>
    );
  }

  const inspectedRole = rolesById[inspectedRoleId] || roles[0] || null;
  const inheritedAssignments = (acl?.effectiveAssignments || []).filter((a) => a.inherited);

  return (
    <div>
      {/* Topbar */}
      <header className="topbar">
        <div className="brand">
          <span>🛡️ ECM Admin Portal</span>
          {info && (
            <>
              <span className="badge-chip ok">ECM: {info.ecmBackend}</span>
              <span className="badge-chip">State: {info.stateBackend}</span>
              <span className="badge-chip">
                RBAC: {info.rbacEnforced ? 'Actief' : 'Advies/POC'}
              </span>
            </>
          )}
        </div>

        <div className="topbar-controls">
          <div className="segmented" title="Kies detailniveau van de rechtenmatrix">
            <button
              className={density === 'compact' ? 'active' : ''}
              onClick={() => setDensity('compact')}
            >
              Compact
            </button>
            <button
              className={density === 'groups' ? 'active' : ''}
              onClick={() => setDensity('groups')}
            >
              5 Groepen
            </button>
            <button
              className={density === 'expert' ? 'active' : ''}
              onClick={() => setDensity('expert')}
            >
              Alle 23 acties
            </button>
          </div>

          {info?.oidcConfigured && (
            info.principal.authType === 'KEYCLOAK_OIDC' ? (
              <>
                <button
                  className="btn sm"
                  style={{ background: '#0284c7', color: '#fff', borderColor: '#0284c7' }}
                  onClick={async () => {
                    try {
                      setError(null);
                      const res = await api.getWebDavToken();
                      setWebdavTokenInfo(res);
                    } catch (e) {
                      setError(e instanceof Error ? e.message : String(e));
                    }
                  }}
                >
                  🔑 WebDAV-token
                </button>
                <a
                  href="https://localhost:8443/wopi/oidc/logout"
                  className="btn sm"
                  style={{ textDecoration: 'none', background: '#059669', color: '#fff', borderColor: '#059669' }}
                  title={`Ingelogd via Keycloak/ISVD: ${info.principal.groups.join(', ') || 'geen groepen in JWT'}`}
                >
                  🔐 {info.principal.userId} ({info.principal.groups.length} groepen) · Uitloggen
                </a>
              </>
            ) : (
              <a
                href="https://localhost:8443/wopi/oidc/login"
                className="btn sm"
                style={{ textDecoration: 'none', background: '#4f46e5', color: '#fff', borderColor: '#4f46e5' }}
              >
                🔐 Inloggen met Keycloak/ISVD
              </a>
            )
          )}

          {info?.devPersonas && (
            <select
              value={devUser}
              onChange={(e) => setDevUser(e.target.value)}
              title="Actieve gebruiker: kies 'Auto (Keycloak SSO)' of een lokale dev-persona"
            >
              <option value="">🔑 Auto (Keycloak SSO / standaard)</option>
              {info.devPersonas.map((p) => (
                <option key={p.userId} value={p.userId}>
                  👤 {p.displayName}
                </option>
              ))}
            </select>
          )}

          <button className="btn primary" onClick={() => setSimOpen(true)}>
            🔍 Test rechten als...
          </button>
        </div>
      </header>

      {/* Navigation Tabs */}
      <nav className="nav-tabs">
        <div className="tabs-left">
          <button
            className={`tab-btn ${tab === 'acl' ? 'active' : ''}`}
            onClick={() => setTab('acl')}
          >
            🛡️ Rechten &amp; Mappenboom
          </button>
          <button
            className={`tab-btn ${tab === 'roles' ? 'active' : ''}`}
            onClick={() => setTab('roles')}
          >
            🎭 Rollen-catalogus ({roles.length})
          </button>
          <button
            className={`tab-btn ${tab === 'userstate' ? 'active' : ''}`}
            onClick={() => setTab('userstate')}
          >
            ⭐ Favorieten ({favorites.length}) &amp; Abonnementen ({subscriptions.length})
          </button>
        </div>
        <div className="inline-form">
          <form className="inline-form" onSubmit={handleSearch}>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="🔍 Zoek in hele ECM (bv. Needle)..."
              style={{ width: 230 }}
            />
            <button className="btn primary sm" type="submit" disabled={searching}>
              {searching ? '...' : 'Zoek'}
            </button>
            {searchResult && (
              <button
                className="btn sm"
                type="button"
                onClick={() => {
                  setSearchQuery('');
                  setSearchResult(null);
                }}
              >
                ✕
              </button>
            )}
          </form>
          <a
            href="/api/v1/openapi.json"
            target="_blank"
            rel="noreferrer"
            className="muted"
            style={{ textDecoration: 'none' }}
          >
            OpenAPI v1 JSON ↗
          </a>
        </div>
      </nav>

      {/* Global feedback banners & Instant Server-Side Search Results */}
      <div style={{ padding: '10px 18px 0', maxWidth: 1520, margin: '0 auto' }}>
        {error && <div className="banner error">⚠️ {error}</div>}
        {notice && <div className="banner success">✅ {notice}</div>}

        {searchResult && (
          <div className="card" style={{ marginBottom: 12 }}>
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  🔍 Zoekresultaten voor &ldquo;{searchResult.query}&rdquo; — {searchResult.totalHits} treffer(s)
                </h3>
                <div className="muted">
                  Engine: <code>{searchResult.engine}</code> · <strong>{searchResult.durationMs} ms</strong> ·{' '}
                  {searchResult.scannedNodes} nodes gescand (1 server-call i.p.v. honderden WebDAV PROPFINDs)
                </div>
              </div>
              <button className="btn sm" onClick={() => setSearchResult(null)}>
                Sluiten ✕
              </button>
            </div>
            {searchResult.hits.length === 0 ? (
              <p className="muted">Geen resultaten gevonden.</p>
            ) : (
              <table className="compact-table">
                <thead>
                  <tr>
                    <th>Naam</th>
                    <th>Pad</th>
                    <th>Match</th>
                    <th style={{ width: 140 }}>Openen</th>
                  </tr>
                </thead>
                <tbody>
                  {searchResult.hits.map((hit) => (
                    <tr key={hit.path}>
                      <td>
                        {hit.collection ? '📁' : '📄'} <strong>{hit.name}</strong>
                      </td>
                      <td>
                        <code className="muted">{hit.path}</code>
                      </td>
                      <td className="muted">{hit.matchedIn}</td>
                      <td>
                        <button
                          className="btn sm"
                          onClick={() => {
                            const folderTarget = hit.collection ? hit.path : hit.parentPath;
                            setTab('acl');
                            selectFolder(folderTarget);
                            setSearchResult(null);
                          }}
                        >
                          Ga naar map →
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>

      {/* TAB 1: Compact Folder Tree + ACL Cockpit */}
      {tab === 'acl' && (
        <div className="main-layout">
          {/* Left: Folder Tree */}
          <aside className="card">
            <div className="card-header">
              <h2 className="card-title">Mappenstructuur</h2>
              <button className="btn sm" onClick={() => refreshAll(selectedPath)}>
                ↻
              </button>
            </div>
            {tree ? renderTree(tree) : <p className="muted">Laden...</p>}

            <div style={{ marginTop: 12, paddingTop: 10, borderTop: '1px solid var(--border)' }}>
              <div className="muted" style={{ marginBottom: 5 }}>
                Nieuwe map in <code>{selectedPath}</code> (tip: <code>@pdf</code>, <code>@dossier=...</code>)
              </div>
              <div className="inline-form">
                <input
                  type="text"
                  value={newFolderName}
                  onChange={(e) => setNewFolderName(e.target.value)}
                  placeholder="@pdf Facturen"
                  style={{ flex: 1 }}
                />
                <button className="btn primary sm" onClick={handleCreateFolder}>
                  + Maak
                </button>
              </div>
            </div>

            <div className="legend-grid">
              {roles.map((r) => (
                <span
                  key={r.roleId}
                  className="role-pill"
                  style={{ background: r.color, cursor: 'pointer' }}
                  onClick={() => setInspectedRoleId(r.roleId)}
                  title={r.description}
                >
                  {r.symbol} {r.shortCode}
                </span>
              ))}
            </div>
          </aside>

          {/* Right: Selected Folder ACL & Action View */}
          <section>
            <div className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">
                    📁 {selectedPath}{' '}
                    <span className="muted" style={{ fontWeight: 500 }}>
                      ({inheritDraft ? '🔗 Erft rechten van bovenliggende map' : '✂️ Overerving doorbroken'})
                    </span>
                  </h2>
                  <div className="muted">
                    Opgeslagen in App State Store: <strong>{acl?.stateBackend || info?.stateBackend}</strong>
                  </div>
                </div>
                <div className="inline-form">
                  <button className="btn sm" onClick={handlePinFavorite}>
                    ⭐ Favoriet
                  </button>
                  <button className="btn sm" onClick={handleSubscribe}>
                    🔔 Abonneer
                  </button>
                  {selectedPath !== '/' && (
                    <button
                      className="btn sm"
                      onClick={() => setInheritDraft((v) => !v)}
                    >
                      {inheritDraft ? '✂️ Overerving doorbreken' : '🔗 Overerving herstellen'}
                    </button>
                  )}
                  <button className="btn primary sm" onClick={() => persistAcl(false)}>
                    💾 Opslaan
                  </button>
                  {acl?.nativeSyncSupported && (
                    <button className="btn sm" onClick={() => persistAcl(true)}>
                      🔄 Opslaan + FileNet CPE Sync
                    </button>
                  )}
                </div>
              </div>

              {/* Add role assignment form */}
              <div
                className="inline-form"
                style={{
                  background: 'var(--surface-muted)',
                  padding: 8,
                  borderRadius: 8,
                  marginBottom: 10
                }}
              >
                <select
                  value={newGranteeType}
                  onChange={(e) => setNewGranteeType(e.target.value as 'GROUP' | 'USER')}
                >
                  <option value="GROUP">AD/ISVD Groep</option>
                  <option value="USER">Gebruiker</option>
                </select>
                <input
                  type="text"
                  value={newGrantee}
                  onChange={(e) => setNewGrantee(e.target.value)}
                  placeholder="CN=FN_Editors,OU=Groups,O=ISVD"
                  style={{ minWidth: 230, flex: 1 }}
                />
                <select value={newRoleId} onChange={(e) => setNewRoleId(e.target.value)}>
                  {roles.map((r) => (
                    <option key={r.roleId} value={r.roleId}>
                      {r.symbol} {r.label}
                    </option>
                  ))}
                </select>
                <select
                  value={newDenyCap}
                  onChange={(e) => setNewDenyCap(e.target.value)}
                  title="Optionele expliciete blokkade (Deny wint altijd)"
                >
                  <option value="">Geen expliciete Deny</option>
                  <option value="CONTENT_DOWNLOAD">⛔ Geen Downloaden</option>
                  <option value="DOC_REDACT">⛔ Geen Zwartlakken</option>
                  <option value="NODE_TRASH_RESTORE">⛔ Geen Verwijderen</option>
                  <option value="NODE_SHARE">⛔ Geen Delen</option>
                </select>
                <button className="btn primary sm" onClick={addAssignmentToDraft}>
                  + Toekennen
                </button>
              </div>

              <table className="compact-table">
                <thead>
                  <tr>
                    <th>Groep / Gebruiker</th>
                    <th>Rol (symbool &amp; kleur)</th>
                    <th>Uitzonderingen</th>
                    <th>Bron</th>
                    <th style={{ width: 70 }}>Actie</th>
                  </tr>
                </thead>
                <tbody>
                  {inheritedAssignments.map((a, idx) => {
                    const role = rolesById[a.roleId];
                    return (
                      <tr key={`inh-${idx}`} style={{ opacity: 0.78 }}>
                        <td>
                          {a.granteeType === 'GROUP' ? '👥' : '👤'} {a.grantee}
                        </td>
                        <td>
                          <span
                            className="role-pill"
                            style={{ background: role?.color || '#64748b', cursor: 'pointer' }}
                            onClick={() => setInspectedRoleId(a.roleId)}
                          >
                            {role?.symbol || '●'} {role?.label || a.roleId}
                          </span>
                        </td>
                        <td>
                          {a.explicitDeny.map((d) => (
                            <span key={d} className="deny-pill">
                              ⛔ {d}
                            </span>
                          ))}
                        </td>
                        <td className="muted">↓ Overgeërfd ({a.inheritedFrom})</td>
                        <td className="muted">—</td>
                      </tr>
                    );
                  })}
                  {localDraft.map((a, idx) => {
                    const role = rolesById[a.roleId];
                    return (
                      <tr key={`loc-${idx}`}>
                        <td>
                          {a.granteeType === 'GROUP' ? '👥' : '👤'} <strong>{a.grantee}</strong>
                        </td>
                        <td>
                          <span
                            className="role-pill"
                            style={{ background: role?.color || '#64748b', cursor: 'pointer' }}
                            onClick={() => setInspectedRoleId(a.roleId)}
                          >
                            {role?.symbol || '●'} {role?.label || a.roleId}
                          </span>
                        </td>
                        <td>
                          {a.explicitDeny.map((d) => (
                            <span key={d} className="deny-pill">
                              ⛔ {d}
                            </span>
                          ))}
                        </td>
                        <td>● Lokaal</td>
                        <td>
                          <button
                            className="btn danger sm"
                            onClick={() => removeDraftAssignment(idx)}
                          >
                            ✕
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                  {inheritedAssignments.length === 0 && localDraft.length === 0 && (
                    <tr>
                      <td colSpan={5} className="muted">
                        Nog geen roltoewijzingen op deze map. Voeg hierboven een AD/ISVD-groep toe.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            {/* Action Matrix Card adapting to Compact / 5 Groepen / Alle 23 acties */}
            {inspectedRole && (
              <div className="card">
                <div className="card-header">
                  <div className="inline-form">
                    <h3 className="card-title">Actie-overzicht voor:</h3>
                    <select
                      value={inspectedRole.roleId}
                      onChange={(e) => setInspectedRoleId(e.target.value)}
                    >
                      {roles.map((r) => (
                        <option key={r.roleId} value={r.roleId}>
                          {r.symbol} {r.label}
                        </option>
                      ))}
                    </select>
                    <span className="role-pill" style={{ background: inspectedRole.color }}>
                      {inspectedRole.symbol} {inspectedRole.shortCode}
                    </span>
                  </div>

                  {density === 'expert' && (
                    <div className="segmented light">
                      <button
                        className={targetFilter === 'all' ? 'active' : ''}
                        onClick={() => setTargetFilter('all')}
                      >
                        Alle
                      </button>
                      <button
                        className={targetFilter === 'folder' ? 'active' : ''}
                        onClick={() => setTargetFilter('folder')}
                      >
                        📁 Folder
                      </button>
                      <button
                        className={targetFilter === 'document' ? 'active' : ''}
                        onClick={() => setTargetFilter('document')}
                      >
                        📄 Document
                      </button>
                    </div>
                  )}
                </div>

                {/* MODE 1: COMPACT */}
                {density === 'compact' && (
                  <div className="role-cards-grid">
                    {roles.map((r) => (
                      <div
                        key={r.roleId}
                        className={`role-card ${r.roleId === inspectedRole.roleId ? 'active' : ''}`}
                        style={{ borderColor: r.roleId === inspectedRole.roleId ? r.color : undefined }}
                        onClick={() => setInspectedRoleId(r.roleId)}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                          <span className="role-pill" style={{ background: r.color }}>
                            {r.symbol} {r.label}
                          </span>
                          <span className="muted">
                            {Object.keys(r.capabilities).length} acties
                          </span>
                        </div>
                        <div className="muted" style={{ marginBottom: 6 }}>
                          {r.description}
                        </div>
                        <div style={{ fontSize: 11, fontWeight: 600 }}>
                          📁 Folders: {r.hasFolderAccess ? '✅' : '❌'} &nbsp;|&nbsp; 📄 Inhoud:{' '}
                          {r.hasDocumentContentAccess ? '✅' : '❌'} &nbsp;|&nbsp; ⬇️{' '}
                          {r.contentDownloadRateLimitPerMin > 0
                            ? `${r.contentDownloadRateLimitPerMin}/min`
                            : '0/min'}
                        </div>
                        {r.boundGroups && r.boundGroups.length > 0 && (
                          <div className="muted" style={{ fontSize: 10, marginTop: 4 }}>
                            👥 {r.boundGroups.join(', ')}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}

                {/* MODE 2: 5 GROEPEN */}
                {density === 'groups' && (
                  <div className="group-grid">
                    {groups.map((g) => {
                      const activeCaps = g.capabilities.filter(
                        (c) => inspectedRole.capabilities[c.id] && inspectedRole.capabilities[c.id] !== 'NONE'
                      );
                      return (
                        <div key={g.id} className="group-card">
                          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                            <strong>
                              {g.icon} {g.label}
                            </strong>
                            <span className="muted">
                              {activeCaps.length}/{g.capabilities.length}
                            </span>
                          </div>
                          {g.capabilities.map((c) => {
                            const scope = inspectedRole.capabilities[c.id] || 'NONE';
                            return (
                              <div
                                key={c.id}
                                style={{
                                  display: 'flex',
                                  justifyContent: 'space-between',
                                  fontSize: 12,
                                  padding: '2px 0'
                                }}
                              >
                                <span style={{ opacity: scope === 'NONE' ? 0.45 : 1 }}>{c.label}</span>
                                <span>{formatScopeBadge(scope)}</span>
                              </div>
                            );
                          })}
                        </div>
                      );
                    })}
                  </div>
                )}

                {/* MODE 3: ALLE 23 ACTIES (EXPERT) */}
                {density === 'expert' && (
                  <table className="compact-table">
                    <thead>
                      <tr>
                        <th>Groep</th>
                        <th>Actie</th>
                        <th>📁 Folder</th>
                        <th>📄 Document</th>
                        <th>FileNet Mask</th>
                      </tr>
                    </thead>
                    <tbody>
                      {groups.flatMap((g) =>
                        g.capabilities
                          .filter((c) =>
                            targetFilter === 'folder'
                              ? c.appliesToFolder
                              : targetFilter === 'document'
                              ? c.appliesToDocument
                              : true
                          )
                          .map((c) => {
                            const scope = inspectedRole.capabilities[c.id] || 'NONE';
                            const fAllowed = c.appliesToFolder && (scope === 'FOLDER_ONLY' || scope === 'BOTH');
                            const dAllowed = c.appliesToDocument && (scope === 'DOCUMENT_ONLY' || scope === 'BOTH');
                            return (
                              <tr key={c.id}>
                                <td className="muted">
                                  {g.icon} {g.label}
                                </td>
                                <td>
                                  <strong>{c.label}</strong>
                                  <div className="muted">{c.description}</div>
                                </td>
                                <td>{!c.appliesToFolder ? '—' : fAllowed ? '✅' : '❌'}</td>
                                <td>{!c.appliesToDocument ? '—' : dAllowed ? '✅' : '❌'}</td>
                                <td className="muted">
                                  <code>0x{c.fileNetAccessMask.toString(16)}</code>
                                </td>
                              </tr>
                            );
                          })
                      )}
                    </tbody>
                  </table>
                )}
              </div>
            )}
          </section>
        </div>
      )}

      {/* TAB 2: Configurable Role Catalog Editor */}
      {tab === 'roles' && (
        <div className="single-layout">
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">🎭 Configureerbare Rollen-catalogus</h2>
                <div className="muted">
                  Hernoem rollen, pas symbool/kleur aan of verplaats acties tussen rollen zonder code-release.
                </div>
              </div>
              <div className="inline-form">
                <button className="btn" onClick={createBlankRole}>
                  + Nieuwe rol
                </button>
                <button className="btn danger" onClick={handleResetRoles}>
                  ↺ Herstel 8 standaardrollen
                </button>
              </div>
            </div>

            <div className="role-cards-grid">
              {roles.map((r) => (
                <div
                  key={r.roleId}
                  className={`role-card ${editingRole?.roleId === r.roleId ? 'active' : ''}`}
                  style={{ borderColor: editingRole?.roleId === r.roleId ? r.color : undefined }}
                  onClick={() => setEditingRole(r)}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                    <span className="role-pill" style={{ background: r.color }}>
                      {r.symbol} {r.label}
                    </span>
                    <code className="muted">{r.roleId}</code>
                  </div>
                  <div className="muted">{r.description}</div>
                  <div style={{ fontSize: 11, marginTop: 6, fontWeight: 600 }}>
                    ⬇️ DLP Download-limiet:{' '}
                    {r.contentDownloadRateLimitPerMin > 0
                      ? `${r.contentDownloadRateLimitPerMin} docs/min`
                      : '⛔ 0 (geen downloads)'}
                  </div>
                  {r.boundGroups && r.boundGroups.length > 0 && (
                    <div className="muted" style={{ fontSize: 10, marginTop: 3 }}>
                      👥 ISVD/AD: {r.boundGroups.join(', ')}
                    </div>
                  )}
                </div>
              ))}
            </div>

            {editingRole && (
              <div style={{ borderTop: '1px solid var(--border)', paddingTop: 14 }}>
                <div className="card-header">
                  <h3 className="card-title">
                    Bewerk rol: <code>{editingRole.roleId}</code>
                  </h3>
                  <button className="btn primary" onClick={handleSaveRole}>
                    💾 Rol opslaan
                  </button>
                </div>

                <div className="inline-form" style={{ marginBottom: 12 }}>
                  <label>
                    Naam:{' '}
                    <input
                      type="text"
                      value={editingRole.label}
                      onChange={(e) => setEditingRole({ ...editingRole, label: e.target.value })}
                    />
                  </label>
                  <label>
                    Code:{' '}
                    <input
                      type="text"
                      value={editingRole.shortCode}
                      style={{ width: 90 }}
                      onChange={(e) => setEditingRole({ ...editingRole, shortCode: e.target.value })}
                    />
                  </label>
                  <label>
                    Symbool:{' '}
                    <input
                      type="text"
                      value={editingRole.symbol}
                      style={{ width: 60 }}
                      onChange={(e) => setEditingRole({ ...editingRole, symbol: e.target.value })}
                    />
                  </label>
                  <label>
                    Kleur:{' '}
                    <input
                      type="color"
                      value={editingRole.color}
                      onChange={(e) => setEditingRole({ ...editingRole, color: e.target.value })}
                    />
                  </label>
                  <label style={{ flex: 1, minWidth: 260 }}>
                    Omschrijving:{' '}
                    <input
                      type="text"
                      value={editingRole.description}
                      style={{ width: '80%' }}
                      onChange={(e) => setEditingRole({ ...editingRole, description: e.target.value })}
                    />
                  </label>
                </div>

                <div
                  className="inline-form"
                  style={{
                    background: 'var(--surface-muted)',
                    padding: 8,
                    borderRadius: 8,
                    marginBottom: 12
                  }}
                >
                  <label style={{ flex: 1, minWidth: 320 }}>
                    👥 Gekoppelde ISVD / AD / Keycloak groepen (komma-gescheiden):{' '}
                    <input
                      type="text"
                      value={(editingRole.boundGroups || []).join(', ')}
                      style={{ width: '100%', marginTop: 4 }}
                      placeholder="CN=FN_Editors,OU=Groups,O=ISVD, fnp8-editor"
                      onChange={(e) =>
                        setEditingRole({
                          ...editingRole,
                          boundGroups: e.target.value
                            .split(',')
                            .map((s) => s.trim())
                            .filter(Boolean)
                        })
                      }
                    />
                  </label>
                  <label>
                    ⬇️ Max. binaire downloads/min (DLP):{' '}
                    <input
                      type="number"
                      min={0}
                      max={10000}
                      value={editingRole.contentDownloadRateLimitPerMin ?? 0}
                      style={{ width: 95, marginTop: 4, display: 'block', padding: '5px 8px', border: '1px solid var(--border)', borderRadius: 6 }}
                      onChange={(e) =>
                        setEditingRole({
                          ...editingRole,
                          contentDownloadRateLimitPerMin: Math.max(0, parseInt(e.target.value || '0', 10) || 0)
                        })
                      }
                    />
                  </label>
                </div>

                <table className="compact-table">
                  <thead>
                    <tr>
                      <th>Groep</th>
                      <th>Actie (stabiele capability)</th>
                      <th>Toekenning voor deze rol</th>
                    </tr>
                  </thead>
                  <tbody>
                    {groups.flatMap((g) =>
                      g.capabilities.map((c) => {
                        const current = editingRole.capabilities[c.id] || 'NONE';
                        return (
                          <tr key={c.id}>
                            <td className="muted">
                              {g.icon} {g.label}
                            </td>
                            <td>
                              <strong>{c.label}</strong> <code className="muted">{c.id}</code>
                            </td>
                            <td>
                              <select
                                value={current}
                                onChange={(e) =>
                                  updateRoleCapability(c.id, e.target.value as CapabilityScope)
                                }
                              >
                                <option value="NONE">❌ Niet toegestaan</option>
                                {c.appliesToFolder && (
                                  <option value="FOLDER_ONLY">📁 Alleen Folder</option>
                                )}
                                {c.appliesToDocument && (
                                  <option value="DOCUMENT_ONLY">📄 Alleen Document</option>
                                )}
                                {c.appliesToFolder && c.appliesToDocument && (
                                  <option value="BOTH">✅ Folder &amp; Document</option>
                                )}
                              </select>
                            </td>
                          </tr>
                        );
                      })
                    )}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: User Favorites & Subscriptions (App State Store) */}
      {tab === 'userstate' && (
        <div className="single-layout">
          <div className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">
                  ⭐ Persoonlijke Favorieten &amp; 🔔 Abonnementen ({info?.principal.userId})
                </h2>
                <div className="muted">
                  Opgeslagen in de externe App State Store (<strong>{info?.stateBackend}</strong>) —
                  schaalt naar 10.000+ gebruikers zonder IBM FileNet P8 te belasten.
                </div>
              </div>
            </div>

            <div className="group-grid">
              <div className="group-card">
                <h3 className="card-title" style={{ marginBottom: 8 }}>
                  ⭐ Favorieten ({favorites.length})
                </h3>
                {favorites.length === 0 && (
                  <p className="muted">Geen favorieten. Pin een map op het eerste tabblad.</p>
                )}
                {favorites.map((f) => (
                  <div
                    key={f.nodePath}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      padding: '4px 0',
                      borderBottom: '1px solid var(--border)'
                    }}
                  >
                    <span>
                      {f.collection ? '📁' : '📄'} <strong>{f.label}</strong>{' '}
                      <code className="muted">{f.nodePath}</code>
                    </span>
                    <button
                      className="btn danger sm"
                      onClick={async () => {
                        await api.removeFavorite(f.nodePath);
                        const r = await api.getFavorites();
                        setFavorites(r.favorites);
                      }}
                    >
                      ✕
                    </button>
                  </div>
                ))}
              </div>

              <div className="group-card">
                <h3 className="card-title" style={{ marginBottom: 8 }}>
                  🔔 Abonnementen ({subscriptions.length})
                </h3>
                {subscriptions.length === 0 && (
                  <p className="muted">Geen abonnementen actief.</p>
                )}
                {subscriptions.map((s) => (
                  <div
                    key={s.nodePath}
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      padding: '4px 0',
                      borderBottom: '1px solid var(--border)'
                    }}
                  >
                    <span>
                      🔔 <code>{s.nodePath}</code>{' '}
                      <span className="muted">({s.eventTypes.join(', ')})</span>
                    </span>
                    <button
                      className="btn danger sm"
                      onClick={async () => {
                        await api.removeSubscription(s.nodePath);
                        const r = await api.getSubscriptions();
                        setSubscriptions(r.subscriptions);
                      }}
                    >
                      ✕
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* WebDAV OIDC Token Modal (zero-password bridge for Windows Explorer) */}
      {webdavTokenInfo && (
        <div className="modal-backdrop" onClick={() => setWebdavTokenInfo(null)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h2 className="card-title">🔑 Persoonlijk WebDAV OIDC-token ({webdavTokenInfo.userId})</h2>
              <button className="btn sm" onClick={() => setWebdavTokenInfo(null)}>
                ✕
              </button>
            </div>
            <p className="muted">
              De gateway draait in <code>oidc-token</code> modus (gewone wachtwoorden worden geweigerd).
              Gebruik dit kortlevende Keycloak JWT in Windows Verkenner als wachtwoord voor{' '}
              <code>{webdavTokenInfo.webdavUnc}</code>:
            </p>
            <div className="group-card" style={{ marginBottom: 10 }}>
              <strong>1. Gebruikersnaam:</strong> <code>{webdavTokenInfo.userId}</code>
              <div style={{ marginTop: 8 }}>
                <strong>2. Token (plak in wachtwoordveld):</strong>
                <textarea
                  readOnly
                  value={webdavTokenInfo.token}
                  rows={4}
                  style={{ width: '100%', marginTop: 4, fontFamily: 'monospace', fontSize: 11 }}
                />
                <button
                  className="btn primary sm"
                  style={{ marginTop: 6 }}
                  onClick={() => {
                    navigator.clipboard?.writeText(webdavTokenInfo.token);
                    setNotice('WebDAV OIDC-token gekopieerd naar klembord.');
                  }}
                >
                  📋 Kopieer token
                </button>
              </div>
            </div>
            <div className="group-card">
              <strong>Of koppel direct als Z:-schijf in PowerShell:</strong>
              <textarea
                readOnly
                value={webdavTokenInfo.netUseCommand}
                rows={3}
                style={{ width: '100%', marginTop: 4, fontFamily: 'monospace', fontSize: 11 }}
              />
              <button
                className="btn sm"
                style={{ marginTop: 6 }}
                onClick={() => {
                  navigator.clipboard?.writeText(webdavTokenInfo.netUseCommand);
                  setNotice('net use commando gekopieerd naar klembord.');
                }}
              >
                📋 Kopieer net use commando
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Effective Permissions Simulator Modal ("Test rechten als...") */}
      {simOpen && (
        <div className="modal-backdrop" onClick={() => setSimOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h2 className="card-title">🔍 Test effectieve rechten op {selectedPath}</h2>
              <button className="btn sm" onClick={() => setSimOpen(false)}>
                ✕
              </button>
            </div>

            <div className="inline-form" style={{ marginBottom: 10 }}>
              {info?.devPersonas && (
                <select onChange={(e) => applyPersonaToSimulator(e.target.value)} defaultValue="">
                  <option value="" disabled>
                    Kies voorbeeld-persona...
                  </option>
                  {info.devPersonas.map((p) => (
                    <option key={p.userId} value={p.userId}>
                      {p.displayName}
                    </option>
                  ))}
                </select>
              )}
              <input
                type="text"
                value={simUserId}
                onChange={(e) => setSimUserId(e.target.value)}
                placeholder="userId"
              />
              <input
                type="text"
                value={simGroupsText}
                onChange={(e) => setSimGroupsText(e.target.value)}
                placeholder="AD/ISVD groepen (komma-gescheiden)"
                style={{ flex: 1, minWidth: 240 }}
              />
              <button className="btn primary" onClick={runSimulation}>
                ▶ Simuleer
              </button>
            </div>

            {simResult && (
              <div>
                <div style={{ marginBottom: 10, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                  {simResult.matchedRoleIds.length === 0 ? (
                    <span className="deny-pill">⛔ Geen matchende rollen (geen toegang)</span>
                  ) : (
                    simResult.matchedRoleIds.map((rid) => {
                      const r = rolesById[rid];
                      return (
                        <span
                          key={rid}
                          className="role-pill"
                          style={{ background: r?.color || '#475569' }}
                        >
                          {r?.symbol || '●'} {r?.label || rid}
                        </span>
                      );
                    })
                  )}
                </div>

                <div className="group-card" style={{ marginBottom: 10 }}>
                  <strong>Herleiding (Audit Trace):</strong>
                  <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
                    {simResult.trace.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                  {typeof simResult.contentDownloadLimitPerMin === 'number' && (
                    <div style={{ marginTop: 8, fontWeight: 600 }}>
                      ⬇️ Effectieve DLP binaire download-limiet:{' '}
                      {simResult.contentDownloadLimitPerMin > 0
                        ? `${simResult.contentDownloadLimitPerMin} docs/min (profiel: ${simResult.contentDownloadProfile})`
                        : `⛔ 0 docs/min — binaire downloads geblokkeerd (profiel: ${simResult.contentDownloadProfile})`}
                    </div>
                  )}
                </div>

                <div className="group-grid">
                  <div className="group-card">
                    <strong>📁 Toegestaan op Folder ({simResult.folderCapabilities.length})</strong>
                    <div className="muted" style={{ marginTop: 4 }}>
                      {simResult.folderCapabilities.join(', ') || 'Geen'}
                    </div>
                  </div>
                  <div className="group-card">
                    <strong>📄 Toegestaan op Document ({simResult.documentCapabilities.length})</strong>
                    <div className="muted" style={{ marginTop: 4 }}>
                      {simResult.documentCapabilities.join(', ') || 'Geen'}
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function formatScopeBadge(scope: CapabilityScope): string {
  switch (scope) {
    case 'BOTH':
      return '📁✅ 📄✅';
    case 'FOLDER_ONLY':
      return '📁✅';
    case 'DOCUMENT_ONLY':
      return '📄✅';
    default:
      return '—';
  }
}
