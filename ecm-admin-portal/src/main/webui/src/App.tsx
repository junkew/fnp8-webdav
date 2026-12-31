import React, { useEffect, useMemo, useState } from 'react';
import { api } from './api';
import { AsyncDirectoryPicker } from './components/AsyncDirectoryPicker';
import { AuditLogTab } from './components/AuditLogTab';
import { DevHelpTab } from './components/DevHelpTab';
import { FileNetMaskBadge } from './components/FileNetMaskBadge';
import { FolderAclTab } from './components/FolderAclTab';
import { GovernanceModal } from './components/GovernanceModal';
import { GroupsOverviewTab } from './components/GroupsOverviewTab';
import { RolesCatalogTab } from './components/RolesCatalogTab';
import { ScopesModal } from './components/ScopesModal';
import { UserStateTab } from './components/UserStateTab';
import type {
  AclAssignment,
  AdminContext,
  CapabilityGroupDef,
  DecodedFileNetBit,
  DepartmentScope,
  DirectoryGroup,
  DirectoryGroupsResponse,
  EffectivePermissions,
  GatewayInfo,
  NodeAclResponse,
  RoleDefinition,
  SearchResult,
  SubtreeScanResponse,
  TreeNode,
  UserFavorite,
  UserSubscription,
  WebDavTokenResponse
} from './types';

type ActiveTab = 'groups' | 'acl' | 'roles' | 'audit' | 'userstate' | 'devhelp';

export function App() {
  const [tab, setTab] = useState<ActiveTab>(() =>
    window.location.hash === '#dev-help' ? 'devhelp' : 'acl'
  );

  const [info, setInfo] = useState<GatewayInfo | null>(null);
  const [adminContext, setAdminContext] = useState<AdminContext | null>(null);
  const [devUser, setDevUser] = useState('');
  const [capabilityGroups, setCapabilityGroups] = useState<CapabilityGroupDef[]>([]);
  const [fileNetBits, setFileNetBits] = useState<DecodedFileNetBit[]>([]);
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [directoryGroupsRes, setDirectoryGroupsRes] = useState<DirectoryGroupsResponse | null>(null);
  const [scopes, setScopes] = useState<DepartmentScope[]>([]);
  const [activeScopeId, setActiveScopeId] = useState<string>('');
  const [scopesModalOpen, setScopesModalOpen] = useState(false);
  const [governanceModalOpen, setGovernanceModalOpen] = useState(false);

  // Lazy-loading folder tree + subtree focus + on-demand FileNet subtree scan + ACL state
  const [subtreeRoot, setSubtreeRoot] = useState('/');
  const [tree, setTree] = useState<TreeNode | null>(null);
  const [subtreeScan, setSubtreeScan] = useState<SubtreeScanResponse | null>(null);
  const [scanningSubtree, setScanningSubtree] = useState(false);
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(() => new Set(['/']));
  const [loadingTreePaths, setLoadingTreePaths] = useState<Set<string>>(() => new Set());
  const [selectedPath, setSelectedPath] = useState('/');
  const [highlightedGroup, setHighlightedGroup] = useState<{ name: string; paths: string[] } | null>(null);
  const [acl, setAcl] = useState<NodeAclResponse | null>(null);
  const [inheritDraft, setInheritDraft] = useState(false);
  const [localDraft, setLocalDraft] = useState<AclAssignment[]>([]);
  const [newGrantee, setNewGrantee] = useState('');

  // Role editor state
  const [editingRole, setEditingRole] = useState<RoleDefinition | null>(null);

  // Favorites & Subscriptions
  const [favorites, setFavorites] = useState<UserFavorite[]>([]);
  const [subscriptions, setSubscriptions] = useState<UserSubscription[]>([]);

  // Simulator modal (with live AD/ISVD User.get_MemberOfGroups lookup!)
  const [simOpen, setSimOpen] = useState(false);
  const [simUserId, setSimUserId] = useState('jdoe');
  const [simResolveDirectory, setSimResolveDirectory] = useState(true);
  const [simGroupsText, setSimGroupsText] = useState('');
  const [simResult, setSimResult] = useState<EffectivePermissions | null>(null);

  // Instant server-side search
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResult, setSearchResult] = useState<SearchResult | null>(null);
  const [searching, setSearching] = useState(false);

  // Passwordless WebDAV Ghost/Phantom token state + modal
  const [webdavTokenInfo, setWebdavTokenInfo] = useState<WebDavTokenResponse | null>(null);
  const [webdavModalOpen, setWebdavModalOpen] = useState(false);
  const [loadingWebdavToken, setLoadingWebdavToken] = useState(false);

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

  const activeScope = useMemo(
    () => scopes.find((s) => s.scopeId === activeScopeId) || null,
    [scopes, activeScopeId]
  );

  const hasUnsavedChanges = useMemo(() => {
    if (!acl) return false;
    if (inheritDraft !== acl.inheritFromParent) return true;
    return JSON.stringify(localDraft) !== JSON.stringify(acl.localAssignments);
  }, [acl, inheritDraft, localDraft]);

  async function refreshAll(pathToLoad = selectedPath, rootForTree = subtreeRoot) {
    try {
      setError(null);
      const [
        infoRes,
        adminCtxRes,
        capRes,
        rolesRes,
        treeRes,
        favRes,
        subRes,
        grpRes,
        scopesRes
      ] = await Promise.allSettled([
        api.getInfo(),
        api.getAdminContext(),
        api.getCapabilities(),
        api.getRoles(),
        api.getTree(rootForTree || '/', 2),
        api.getFavorites(),
        api.getSubscriptions(),
        api.getDirectoryGroups({ rootPath: rootForTree || '/', limit: 50 }),
        api.getScopes()
      ]);

      if (infoRes.status === 'fulfilled') {
        setInfo(infoRes.value);
      } else {
        throw infoRes.reason;
      }
      if (adminCtxRes.status === 'fulfilled') setAdminContext(adminCtxRes.value);
      if (capRes.status === 'fulfilled') {
        setCapabilityGroups(capRes.value.groups);
        setFileNetBits(capRes.value.fileNetBits || []);
      }
      if (rolesRes.status === 'fulfilled') {
        setRoles(rolesRes.value.roles);
        if (!editingRole && rolesRes.value.roles.length > 0) {
          setEditingRole(rolesRes.value.roles[0]);
        }
      }
      if (treeRes.status === 'fulfilled') setTree(treeRes.value);
      if (favRes.status === 'fulfilled') setFavorites(favRes.value.favorites);
      if (subRes.status === 'fulfilled') setSubscriptions(subRes.value.subscriptions);
      if (grpRes.status === 'fulfilled') {
        setDirectoryGroupsRes(grpRes.value);
      } else {
        setDirectoryGroupsRes(null);
      }
      if (scopesRes.status === 'fulfilled') {
        setScopes(scopesRes.value.scopes);
      } else {
        setScopes([]);
      }
      if (adminCtxRes.status === 'fulfilled' && (adminCtxRes.value.isCentralAdmin || adminCtxRes.value.isDelegatedAdmin)) {
        await loadAcl(pathToLoad);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleScanSubtree() {
    try {
      setScanningSubtree(true);
      setError(null);
      const targetRoot = activeScope?.rootPath || subtreeRoot || '/';
      const res = await api.scanSubtreeNativeAcls(targetRoot, 500);
      setSubtreeScan(res);
      setNotice(
        `FileNet subtree-scan voltooid op '${res.rootPath}': ${res.scannedFolderCount} mappen gescand (${res.customAclFolderCount} met eigen rechten, ${res.brokenInheritanceCount} doorbroken overerving).`
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setScanningSubtree(false);
    }
  }

  async function focusSubtree(rootPath: string) {
    const clean = rootPath || '/';
    setSubtreeRoot(clean);
    setSelectedPath(clean);
    setExpandedPaths(new Set([clean]));
    await refreshAll(clean, clean);
  }

  async function activateScope(scopeId: string) {
    setActiveScopeId(scopeId);
    const found = scopes.find((s) => s.scopeId === scopeId);
    const nextRoot = found ? found.rootPath : '/';
    await focusSubtree(nextRoot);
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

  useEffect(() => {
    const onHashChange = () => {
      if (window.location.hash === '#dev-help') {
        setTab('devhelp');
      }
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  async function handleFetchWebDavToken(openModal = false) {
    try {
      setLoadingWebdavToken(true);
      setError(null);
      const res = await api.getWebDavToken();
      setWebdavTokenInfo(res);
      if (openModal) {
        setWebdavModalOpen(true);
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingWebdavToken(false);
    }
  }

  async function handleRevokeWebDavTokens() {
    try {
      setLoadingWebdavToken(true);
      setError(null);
      const res = await api.revokeWebDavTokens();
      setWebdavTokenInfo(null);
      setWebdavModalOpen(false);
      setNotice(`${res.revoked} WebDAV Ghost-token(s) ingetrokken voor ${res.userId}.`);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingWebdavToken(false);
    }
  }

  function selectFolder(path: string) {
    if (hasUnsavedChanges && path !== selectedPath) {
      const ok = window.confirm(
        `Je hebt niet-opgeslagen rechtenwijzigingen op '${selectedPath}'. Wil je doorgaan zonder op te slaan?`
      );
      if (!ok) return;
    }
    setSelectedPath(path);
    loadAcl(path);
  }

  async function toggleExpandTree(path: string) {
    if (expandedPaths.has(path)) {
      setExpandedPaths((prev) => {
        const next = new Set(prev);
        next.delete(path);
        return next;
      });
      return;
    }
    setExpandedPaths((prev) => new Set(prev).add(path));
    setLoadingTreePaths((prev) => new Set(prev).add(path));
    try {
      const subTree = await api.getTree(path, 2);
      setTree((prev) => (prev ? mergeSubtree(prev, subTree) : subTree));
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingTreePaths((prev) => {
        const next = new Set(prev);
        next.delete(path);
        return next;
      });
    }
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

  async function handleCreateFolder(parentPath: string, name: string) {
    try {
      setError(null);
      await api.createFolder(parentPath, name);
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
      setNotice(`'${selectedPath}' toegevoegd aan favorieten.`);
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
      setNotice(`Rol '${editingRole.label}' (${editingRole.roleId}) opgeslagen.`);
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
      await refreshAll(selectedPath, subtreeRoot);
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
      boundGroups: [],
      contentDownloadRateLimitPerMin: 60,
      capabilities: { NODE_VIEW_META: 'BOTH' }
    });
  }

  async function runSimulation(opts?: { userId?: string; groups?: string; resolveDir?: boolean }) {
    try {
      setError(null);
      const raw = opts?.groups ?? simGroupsText;
      const groupList = raw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.simulateAcl({
        path: selectedPath,
        userId: (opts?.userId ?? simUserId).trim() || 'testuser',
        roles: [],
        groups: groupList,
        resolveDirectoryGroups: opts?.resolveDir ?? simResolveDirectory
      });
      setSimResult(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }

  function openSimulateForGroup(group: DirectoryGroup) {
    setSimUserId(`lid-van-${group.shortName}`);
    setSimResolveDirectory(false);
    setSimGroupsText(group.shortName);
    setSimOpen(true);
    runSimulation({ userId: `lid-van-${group.shortName}`, groups: group.shortName, resolveDir: false });
  }

  function applyPersonaToSimulator(personaId: string) {
    const found = info?.devPersonas?.find((p) => p.userId === personaId);
    if (!found) return;
    setSimUserId(found.userId);
    setSimResolveDirectory(false);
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

  return (
    <div>
      {/* Clean Topbar (no hardcoded localhost:8443 links, no misplaced density switch) */}
      <header className="topbar">
        <div className="brand">
          <span>🛡️ ECM Admin Portal</span>
          {info && (
            <>
              <span className="badge-chip ok">ECM: {info.ecmBackend}</span>
              <span className="badge-chip">State: {info.stateBackend}</span>
              {adminContext?.nativeSourceOfTruth && (
                <span className="badge-chip ok">🏛️ CPE Source of Truth</span>
              )}
              {adminContext && (
                <span className="badge-chip">
                  {adminContext.isCentralAdmin
                    ? '👑 Centraal beheerder'
                    : adminContext.isDelegatedAdmin
                    ? `🏢 Afdelingsbeheerder (${adminContext.allowedScopes.length})`
                    : '👁️ Alleen-lezen'}
                </span>
              )}
            </>
          )}
        </div>

        <div className="topbar-controls">
          <div className="inline-form">
            <select
              value={activeScopeId}
              onChange={(e) => activateScope(e.target.value)}
              title="Actieve afdelings-scope (filtert mappenboom, picker en groepen-overzicht)"
            >
              <option value="">🌐 Scope: Alle afdelingen (/)</option>
              {scopes.map((s) => (
                <option key={s.scopeId} value={s.scopeId}>
                  🏢 {s.label} ({s.rootPath})
                </option>
              ))}
            </select>
            <button
              className="btn sm"
              style={{ background: '#1e293b', color: '#f8fafc', borderColor: '#334155' }}
              onClick={() => setScopesModalOpen(true)}
              title="Beheer afdelings-scopes en toegestane AD-groep prefixes"
            >
              ⚙️ Scopes
            </button>
          </div>

          {info?.oidcConfigured &&
            (info.principal.authType === 'KEYCLOAK_OIDC' ? (
              <>
                <button
                  className="btn sm"
                  style={{ background: '#0284c7', color: '#fff', borderColor: '#0284c7' }}
                  onClick={() => handleFetchWebDavToken(true)}
                  disabled={loadingWebdavToken}
                >
                  👻 WebDAV Ghost-token
                </button>
                <a
                  href="/portal/oidc/logout"
                  className="btn sm"
                  style={{
                    textDecoration: 'none',
                    background: '#059669',
                    color: '#fff',
                    borderColor: '#059669'
                  }}
                  title={`Ingelogd via Keycloak/ISVD: ${info.principal.groups.join(', ') || 'geen groepen in JWT'}`}
                >
                  🔐 {info.principal.userId} ({info.principal.groups.length} groepen) · Uitloggen
                </a>
              </>
            ) : (
              <a
                href="/portal/oidc/login"
                className="btn sm"
                style={{
                  textDecoration: 'none',
                  background: '#4f46e5',
                  color: '#fff',
                  borderColor: '#4f46e5'
                }}
              >
                🔐 Inloggen met Keycloak/ISVD
              </a>
            ))}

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
            className={`tab-btn ${tab === 'groups' ? 'active' : ''}`}
            onClick={() => setTab('groups')}
          >
            👥 Groepen-overzicht ({directoryGroupsRes?.totalGroups ?? 0})
          </button>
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
            🎭 Rol-sjablonen ({roles.length})
          </button>
          <button
            className={`tab-btn ${tab === 'audit' ? 'active' : ''}`}
            onClick={() => setTab('audit')}
          >
            📜 Audit Log
          </button>
          <button
            className={`tab-btn ${tab === 'userstate' ? 'active' : ''}`}
            onClick={() => setTab('userstate')}
          >
            ⭐ Favorieten ({favorites.length}) &amp; Abonnementen ({subscriptions.length})
          </button>
          <button
            className={`tab-btn ${tab === 'devhelp' ? 'active' : ''}`}
            onClick={() => {
              setTab('devhelp');
              if (window.location.hash !== '#dev-help') {
                window.history.replaceState(null, '', '#dev-help');
              }
            }}
          >
            🛠️ Dev Hulp &amp; Cheatsheet
          </button>
        </div>
        <div className="inline-form">
          <form className="inline-form" onSubmit={handleSearch}>
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="🔍 Zoek in hele ECM..."
              style={{ width: 220 }}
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
            OpenAPI v1 ↗
          </a>
        </div>
      </nav>

      {/* Global feedback banners & Search Results */}
      <div style={{ padding: '10px 18px 0', maxWidth: 1520, margin: '0 auto' }}>
        {error && <div className="banner error">⚠️ {error}</div>}
        {notice && <div className="banner success">✅ {notice}</div>}

        {searchResult && (
          <div className="card" style={{ marginBottom: 12 }}>
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  🔍 Zoekresultaten voor &ldquo;{searchResult.query}&rdquo; —{' '}
                  {searchResult.totalHits} treffer(s)
                </h3>
                <div className="muted">
                  Engine: <code>{searchResult.engine}</code> ·{' '}
                  <strong>{searchResult.durationMs} ms</strong> · {searchResult.scannedNodes} nodes
                  gescand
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

      {/* TAB 1: Unified Groups Overview Cockpit */}
      {tab === 'groups' && (
        <GroupsOverviewTab
          activeScope={activeScope}
          subtreeRoot={subtreeRoot}
          initialData={directoryGroupsRes}
          nativeSourceOfTruth={Boolean(adminContext?.nativeSourceOfTruth)}
          subtreeScan={subtreeScan}
          scanningSubtree={scanningSubtree}
          onScanSubtree={handleScanSubtree}
          onOpenRole={(roleId) => {
            const found = rolesById[roleId];
            if (found) setEditingRole(found);
            setTab('roles');
          }}
          onOpenFolder={(path) => {
            setTab('acl');
            selectFolder(path);
          }}
          onAssignToFolder={(groupName) => {
            setNewGrantee(groupName);
            setTab('acl');
          }}
          onHighlightGroupInTree={(group) => {
            const paths = group.aclPaths.map((a) => a.path);
            setHighlightedGroup({ name: group.shortName, paths });
            setTab('acl');
            if (paths.length > 0) {
              selectFolder(paths[0]);
            }
          }}
          onSimulateGroup={openSimulateForGroup}
          onOpenScopes={() => setScopesModalOpen(true)}
          onOpenGovernance={() => setGovernanceModalOpen(true)}
        />
      )}

      {/* TAB 2: Folder Tree + ACL + Group Comparison Matrix */}
      {tab === 'acl' && (
        <FolderAclTab
          info={info}
          adminContext={adminContext}
          fileNetBits={fileNetBits}
          tree={tree}
          subtreeRoot={subtreeRoot}
          activeScope={activeScope}
          subtreeScan={subtreeScan}
          scanningSubtree={scanningSubtree}
          expandedPaths={expandedPaths}
          loadingTreePaths={loadingTreePaths}
          selectedPath={selectedPath}
          highlightedGroup={highlightedGroup}
          acl={acl}
          inheritDraft={inheritDraft}
          localDraft={localDraft}
          hasUnsavedChanges={hasUnsavedChanges}
          roles={roles}
          rolesById={rolesById}
          capabilityGroups={capabilityGroups}
          directoryGroups={directoryGroupsRes?.groups || []}
          newGrantee={newGrantee}
          onNewGranteeChange={setNewGrantee}
          onSelectFolder={selectFolder}
          onFocusSubtree={focusSubtree}
          onScanSubtree={handleScanSubtree}
          onClearHighlight={() => setHighlightedGroup(null)}
          onToggleExpand={toggleExpandTree}
          onRefreshTree={() => refreshAll(selectedPath, subtreeRoot)}
          onCreateFolder={handleCreateFolder}
          onInheritDraftChange={setInheritDraft}
          onLocalDraftChange={setLocalDraft}
          onDiscardDraft={() => {
            if (acl) {
              setInheritDraft(acl.inheritFromParent);
              setLocalDraft(acl.localAssignments);
            }
          }}
          onPersistAcl={persistAcl}
          onNativeSaved={async (msg) => {
            setNotice(msg);
            await loadAcl(selectedPath);
          }}
          onError={setError}
          onPinFavorite={handlePinFavorite}
          onSubscribe={handleSubscribe}
          onOpenRoleEditor={(roleId) => {
            const found = rolesById[roleId];
            if (found) setEditingRole(found);
            setTab('roles');
          }}
          onOpenGovernance={() => setGovernanceModalOpen(true)}
        />
      )}

      {/* TAB 3: Configurable Role Catalog Editor */}
      {tab === 'roles' && (
        <RolesCatalogTab
          roles={roles}
          capabilityGroups={capabilityGroups}
          scopeRootPath={activeScope?.rootPath || subtreeRoot || '/'}
          scopePrefixes={activeScope?.groupPrefixes}
          editingRole={editingRole}
          onSelectRole={setEditingRole}
          onChangeEditingRole={setEditingRole}
          onSaveRole={handleSaveRole}
          onResetRoles={handleResetRoles}
          onCreateBlankRole={createBlankRole}
        />
      )}

      {/* TAB 4: Compliance Before/After Audit Log */}
      {tab === 'audit' && (
        <AuditLogTab
          defaultPathPrefix={activeScope?.rootPath || subtreeRoot}
          onOpenFolder={(p) => {
            setTab('acl');
            selectFolder(p);
          }}
        />
      )}

      {/* TAB 4: User Favorites & Subscriptions */}
      {tab === 'userstate' && (
        <UserStateTab
          info={info}
          favorites={favorites}
          subscriptions={subscriptions}
          onRemoveFavorite={async (p) => {
            await api.removeFavorite(p);
            const r = await api.getFavorites();
            setFavorites(r.favorites);
          }}
          onRemoveSubscription={async (p) => {
            await api.removeSubscription(p);
            const r = await api.getSubscriptions();
            setSubscriptions(r.subscriptions);
          }}
          onOpenFolder={(p) => {
            setTab('acl');
            selectFolder(p);
          }}
        />
      )}

      {/* TAB 6: Dev Help & Cheatsheet */}
      {tab === 'devhelp' && (
        <DevHelpTab
          info={info}
          tokenInfo={webdavTokenInfo}
          loadingToken={loadingWebdavToken}
          onFetchToken={() => handleFetchWebDavToken(false)}
          onRevokeTokens={handleRevokeWebDavTokens}
          onCopied={(msg) => setNotice(msg)}
        />
      )}

      {/* WebDAV Ghost/Phantom Token Modal */}
      {webdavModalOpen && webdavTokenInfo && (
        <div className="modal-backdrop" onClick={() => setWebdavModalOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h2 className="card-title">
                👻 Persoonlijk ECM Ghost-token ({webdavTokenInfo.userId})
              </h2>
              <button className="btn sm" onClick={() => setWebdavModalOpen(false)}>
                ✕
              </button>
            </div>
            <p className="muted">
              Dit korte <strong>{webdavTokenInfo.token.length}-tekens</strong> herroepbare WebDAV Ghost/Phantom-token
              vervangt het lange Keycloak JWT in Windows Verkenner voor{' '}
              <code>{webdavTokenInfo.webdavUnc}</code>
              {webdavTokenInfo.expiresAt && (
                <>
                  {' '}· geldig tot <strong>{new Date(webdavTokenInfo.expiresAt).toLocaleString('nl-NL')}</strong>
                </>
              )}
              .
            </p>
            <div className="group-card" style={{ marginBottom: 10 }}>
              <strong>1. Gebruikersnaam:</strong> <code>{webdavTokenInfo.userId}</code>
              <div style={{ marginTop: 8 }}>
                <strong>2. Ghost-token (`ecm_dav_...`, plak in wachtwoordveld):</strong>
                <input
                  type="text"
                  readOnly
                  value={webdavTokenInfo.token}
                  onFocus={(e) => e.currentTarget.select()}
                  style={{ width: '100%', marginTop: 4, fontFamily: 'monospace', fontSize: 12 }}
                />
                <div className="inline-form" style={{ marginTop: 8 }}>
                  <button
                    className="btn primary sm"
                    onClick={() => {
                      navigator.clipboard?.writeText(webdavTokenInfo.token);
                      setNotice('ECM Ghost-token (ecm_dav_...) gekopieerd naar klembord.');
                    }}
                  >
                    📋 Kopieer Ghost-token
                  </button>
                  <button
                    className="btn danger sm"
                    onClick={handleRevokeWebDavTokens}
                    disabled={loadingWebdavToken}
                  >
                    🗑️ Trek mijn tokens in
                  </button>
                  <button
                    className="btn sm"
                    onClick={() => {
                      setWebdavModalOpen(false);
                      setTab('devhelp');
                    }}
                  >
                    🛠️ Open Dev Hulp &amp; Cheatsheet
                  </button>
                </div>
              </div>
            </div>
            <div className="group-card">
              <strong>Of koppel veilig als Z:-schijf in PowerShell (vraagt interactief om Ghost-token — komt niet in history):</strong>
              <textarea
                readOnly
                value={webdavTokenInfo.netUseCommand}
                rows={2}
                style={{ width: '100%', marginTop: 4, fontFamily: 'monospace', fontSize: 11 }}
              />
              <button
                className="btn sm"
                style={{ marginTop: 6 }}
                onClick={() => {
                  navigator.clipboard?.writeText(webdavTokenInfo.netUseCommand);
                  setNotice('Veilig net use commando gekopieerd naar klembord.');
                }}
              >
                📋 Kopieer net use commando
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Phase 2: Delegated Department Scopes Modal */}
      {scopesModalOpen && (
        <ScopesModal
          scopes={scopes}
          selectedPath={selectedPath}
          canManageScopes={adminContext?.canManageScopes !== false}
          onSave={async (scope) => {
            await api.saveScope(scope);
            setNotice(`Afdelings-scope '${scope.label}' opgeslagen.`);
            await refreshAll(selectedPath, subtreeRoot);
          }}
          onDelete={async (scopeId) => {
            await api.deleteScope(scopeId);
            if (activeScopeId === scopeId) setActiveScopeId('');
            setNotice(`Afdelings-scope '${scopeId}' verwijderd.`);
            await refreshAll(selectedPath, subtreeRoot);
          }}
          onActivate={activateScope}
          onClose={() => setScopesModalOpen(false)}
        />
      )}

      {/* Phase 3: Governance / Bulk Copy / Replace Group / Audit Export Modal */}
      {governanceModalOpen && (
        <GovernanceModal
          selectedPath={selectedPath}
          subtreeRoot={activeScope?.rootPath || subtreeRoot || '/'}
          scopePrefixes={activeScope?.groupPrefixes}
          nativeSyncSupported={Boolean(acl?.nativeSyncSupported)}
          onCompleted={async (msg) => {
            setNotice(msg);
            await refreshAll(selectedPath, subtreeRoot);
          }}
          onOpenFolder={(p) => {
            setTab('acl');
            selectFolder(p);
          }}
          onClose={() => setGovernanceModalOpen(false)}
        />
      )}

      {/* Effective Permissions Simulator Modal (with live AD/ISVD User.get_MemberOfGroups!) */}
      {simOpen && (
        <div className="modal-backdrop" onClick={() => setSimOpen(false)}>
          <div className="modal-box" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h2 className="card-title">🔍 Test effectieve rechten op {selectedPath}</h2>
              <button className="btn sm" onClick={() => setSimOpen(false)}>
                ✕
              </button>
            </div>

            <div className="inline-form" style={{ marginBottom: 8 }}>
              <AsyncDirectoryPicker
                mode="USER"
                value={simUserId}
                onChange={setSimUserId}
                placeholder="Zoek échte LDAP/ISVD gebruiker (bv. jdoe, ecm-bewerker)..."
                style={{ minWidth: 240, flex: 1 }}
              />
              {info?.devPersonas && (
                <select
                  onChange={(e) => applyPersonaToSimulator(e.target.value)}
                  defaultValue=""
                >
                  <option value="" disabled>
                    Of dev-persona...
                  </option>
                  {info.devPersonas.map((p) => (
                    <option key={p.userId} value={p.userId}>
                      {p.displayName}
                    </option>
                  ))}
                </select>
              )}
              <button className="btn primary" onClick={() => runSimulation()}>
                ▶ Simuleer
              </button>
            </div>

            <div className="inline-form" style={{ marginBottom: 10 }}>
              <label className="inline-form" style={{ cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={simResolveDirectory}
                  onChange={(e) => setSimResolveDirectory(e.target.checked)}
                />
                <span>
                  🔄 Haal echte AD/ISVD-groepen van gebruiker automatisch op (
                  <code>User.get_MemberOfGroups()</code>)
                </span>
              </label>
              <input
                type="text"
                value={simGroupsText}
                onChange={(e) => setSimGroupsText(e.target.value)}
                placeholder="Optionele extra 'wat-als' groepen (komma-gescheiden)"
                style={{ flex: 1, minWidth: 220 }}
              />
            </div>

            {simResult && (
              <div>
                {simResult.resolvedDirectoryGroups && simResult.resolvedDirectoryGroups.length > 0 && (
                  <div className="hint-banner" style={{ marginBottom: 8 }}>
                    <strong>🟢 Live AD/ISVD-groepen opgehaald voor {simResult.userId}:</strong>{' '}
                    {simResult.resolvedDirectoryGroups.map((g) => (
                      <span key={g} className="source-chip ldap" style={{ marginLeft: 4 }}>
                        👥 {g}
                      </span>
                    ))}
                  </div>
                )}

                {/* Live FileNet CPE Effective Bitmask Evaluation (Source of Truth) */}
                {simResult.nativeEvaluation && (
                  <div className="group-card" style={{ marginBottom: 10, background: '#f8fafc' }}>
                    <div className="inline-form" style={{ justifyContent: 'space-between', marginBottom: 8 }}>
                      <div>
                        <strong>🏛️ Live FileNet CPE Effectief Recht (Bron van waarheid)</strong>
                        <div className="muted" style={{ fontSize: 11 }}>
                          Exacte FileNet-evaluatie: som van ALLOW-masks minus DENY-masks (incl. #AUTHENTICATED-USERS &amp; #CREATOR-OWNER).
                        </div>
                      </div>
                      <FileNetMaskBadge mask={simResult.nativeEvaluation.decodedEffectiveMask} />
                    </div>
                    {simResult.nativeEvaluation.decodedDenyMask && (
                      <div style={{ marginBottom: 8 }}>
                        <strong style={{ color: '#b91c1c' }}>⛔ Actieve DENY-blokkade:</strong>{' '}
                        <FileNetMaskBadge
                          mask={simResult.nativeEvaluation.decodedDenyMask}
                          accessType="DENY"
                          compact
                        />
                      </div>
                    )}
                    {simResult.nativeEvaluation.contributions.length === 0 ? (
                      <div className="muted">⛔ Geen enkele FileNet ACL-regel matcht deze gebruiker/groepen op deze map.</div>
                    ) : (
                      <table className="compact-table">
                        <thead>
                          <tr>
                            <th>Bijdragende Principal</th>
                            <th>Type</th>
                            <th>Bitmask</th>
                            <th>Waarom matcht dit?</th>
                            <th>Herkomst</th>
                          </tr>
                        </thead>
                        <tbody>
                          {simResult.nativeEvaluation.contributions.map((c, idx) => (
                            <tr key={idx}>
                              <td>
                                <strong>{c.granteeName}</strong>
                              </td>
                              <td>
                                {c.accessType === 'DENY' ? (
                                  <span className="deny-pill">⛔ DENY</span>
                                ) : (
                                  <span className="status-pill active">✅ ALLOW</span>
                                )}
                              </td>
                              <td>
                                <FileNetMaskBadge
                                  mask={c.decodedMask}
                                  accessType={c.accessType}
                                  depthLabel={c.depthLabel}
                                  sourceLabel={c.sourceLabel}
                                  compact
                                />
                              </td>
                              <td style={{ fontSize: 11 }}>{c.matchedBecause}</td>
                              <td className="muted" style={{ fontSize: 11 }}>
                                {c.sourceLabel}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                )}

                {/* Layer-2 Gateway Policy overlay on this folder */}
                {simResult.folderPolicy && simResult.folderPolicy.restricted && (
                  <div className="banner warning" style={{ marginBottom: 10 }}>
                    <span>
                      🛡️ <strong>Actief Gateway-beleid (Laag 2) op {selectedPath}:</strong>{' '}
                      {!simResult.folderPolicy.allowFiles && 'Geen uploads · '}
                      {!simResult.folderPolicy.allowSubfolders && 'Geen submappen · '}
                      {simResult.folderPolicy.blockDownload && '⛔ DLP Download geblokkeerd · '}
                      {simResult.folderPolicy.maxFileSizeMb > 0 &&
                        `Max ${simResult.folderPolicy.maxFileSizeMb} MB · `}
                      {simResult.folderPolicy.allowedExtensions.length > 0 &&
                        `Alleen ${simResult.folderPolicy.allowedExtensions.join(', ')} · `}
                      {simResult.folderPolicy.reason}
                    </span>
                  </div>
                )}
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
                    <strong>
                      📄 Toegestaan op Document ({simResult.documentCapabilities.length})
                    </strong>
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

function mergeSubtree(root: TreeNode, replacement: TreeNode): TreeNode {
  if (root.path === replacement.path) {
    return replacement;
  }
  if (!root.children || root.children.length === 0) {
    return root;
  }
  return {
    ...root,
    children: root.children.map((child) => mergeSubtree(child, replacement))
  };
}
