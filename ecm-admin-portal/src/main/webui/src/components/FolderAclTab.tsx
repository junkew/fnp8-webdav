import React, { useMemo, useState } from 'react';
import type {
  AclAssignment,
  CapabilityGroupDef,
  CapabilityScope,
  DepartmentScope,
  DirectoryGroup,
  GatewayInfo,
  NodeAclResponse,
  RoleDefinition,
  TargetFilter,
  TreeNode,
  ViewDensity
} from '../types';
import { AsyncDirectoryPicker, type PickerItem } from './AsyncDirectoryPicker';

interface Props {
  info: GatewayInfo | null;
  tree: TreeNode | null;
  subtreeRoot: string;
  activeScope: DepartmentScope | null;
  expandedPaths: Set<string>;
  loadingTreePaths: Set<string>;
  selectedPath: string;
  highlightedGroup: { name: string; paths: string[] } | null;
  acl: NodeAclResponse | null;
  inheritDraft: boolean;
  localDraft: AclAssignment[];
  hasUnsavedChanges: boolean;
  roles: RoleDefinition[];
  rolesById: Record<string, RoleDefinition>;
  capabilityGroups: CapabilityGroupDef[];
  directoryGroups: DirectoryGroup[];
  newGrantee: string;
  onNewGranteeChange: (val: string) => void;
  onSelectFolder: (path: string) => void;
  onFocusSubtree: (path: string) => void;
  onClearHighlight: () => void;
  onToggleExpand: (path: string) => void;
  onRefreshTree: () => void;
  onCreateFolder: (parentPath: string, name: string) => Promise<void>;
  onInheritDraftChange: (v: boolean) => void;
  onLocalDraftChange: (next: AclAssignment[]) => void;
  onDiscardDraft: () => void;
  onPersistAcl: (syncNative: boolean) => Promise<void>;
  onPinFavorite: () => Promise<void>;
  onSubscribe: () => Promise<void>;
  onOpenRoleEditor: (roleId: string) => void;
  onOpenGovernance: () => void;
}

export function FolderAclTab({
  info,
  tree,
  subtreeRoot,
  activeScope,
  expandedPaths,
  loadingTreePaths,
  selectedPath,
  highlightedGroup,
  acl,
  inheritDraft,
  localDraft,
  hasUnsavedChanges,
  roles,
  rolesById,
  capabilityGroups,
  directoryGroups,
  newGrantee,
  onNewGranteeChange,
  onSelectFolder,
  onFocusSubtree,
  onClearHighlight,
  onToggleExpand,
  onRefreshTree,
  onCreateFolder,
  onInheritDraftChange,
  onLocalDraftChange,
  onDiscardDraft,
  onPersistAcl,
  onPinFavorite,
  onSubscribe,
  onOpenRoleEditor,
  onOpenGovernance
}: Props) {
  const [density, setDensity] = useState<ViewDensity>('groups');
  const [targetFilter, setTargetFilter] = useState<TargetFilter>('all');
  const [inspectedRoleId, setInspectedRoleId] = useState<string>('editor');
  const [newGranteeType, setNewGranteeType] = useState<'GROUP' | 'USER'>('GROUP');
  const [newRoleId, setNewRoleId] = useState('editor');
  const [newDenyCap, setNewDenyCap] = useState('');
  const [newFolderName, setNewFolderName] = useState('');
  const [treeFilterText, setTreeFilterText] = useState('');
  const [onlyCustomAclTree, setOnlyCustomAclTree] = useState(false);

  const inspectedRole = rolesById[inspectedRoleId] || roles[0] || null;
  const inheritedAssignments = useMemo(
    () => (inheritDraft ? (acl?.effectiveAssignments || []).filter((a) => a.inherited) : []),
    [acl, inheritDraft]
  );

  const previewAssignments = useMemo(
    () => [...inheritedAssignments, ...localDraft],
    [inheritedAssignments, localDraft]
  );

  const highlightedPathSet = useMemo(
    () => new Set(highlightedGroup?.paths || []),
    [highlightedGroup]
  );

  // Suggest groups already used in this subtree or current folder first (great for 2,000+ groups)
  const suggestedGroupItems = useMemo<PickerItem[]>(() => {
    const seen = new Set<string>();
    const items: PickerItem[] = [];
    for (const a of previewAssignments) {
      if (a.granteeType === 'GROUP' && !seen.has(a.grantee.toLowerCase())) {
        seen.add(a.grantee.toLowerCase());
        const r = rolesById[a.roleId];
        items.push({
          value: a.grantee,
          label: a.grantee,
          sublabel: `Al op deze map (${r?.label || a.roleId})`,
          badge: '📁 Deze map'
        });
      }
    }
    for (const g of directoryGroups) {
      if (g.usedInSubtree && !seen.has(g.shortName.toLowerCase())) {
        seen.add(g.shortName.toLowerCase());
        items.push({
          value: g.shortName,
          label: g.shortName,
          sublabel: g.boundRoles.map((r) => r.label).join(', ') || g.distinguishedName || undefined,
          badge: '📌 Subtree'
        });
      }
    }
    return items;
  }, [previewAssignments, directoryGroups, rolesById]);

  const breadcrumbs = useMemo(() => {
    const parts = selectedPath === '/' ? [] : selectedPath.split('/').filter(Boolean);
    const out: Array<{ label: string; path: string }> = [{ label: '🏠 /', path: '/' }];
    let acc = '';
    for (const p of parts) {
      acc += '/' + p;
      out.push({ label: p, path: acc });
    }
    return out;
  }, [selectedPath]);

  function addAssignmentToDraft() {
    if (!newGrantee.trim()) return;
    const entry: AclAssignment = {
      grantee: newGrantee.trim(),
      granteeType: newGranteeType,
      roleId: newRoleId,
      extraAllow: [],
      explicitDeny: newDenyCap ? [newDenyCap] : []
    };
    onLocalDraftChange([...localDraft, entry]);
    setNewDenyCap('');
  }

  function removeDraftAssignment(index: number) {
    onLocalDraftChange(localDraft.filter((_, i) => i !== index));
  }

  async function handleCreate() {
    if (!newFolderName.trim()) return;
    await onCreateFolder(selectedPath, newFolderName.trim());
    setNewFolderName('');
  }

  function hasCustomAcl(node: TreeNode): boolean {
    return (
      !node.aclSummary.inheritFromParent ||
      (node.aclSummary.assignmentCount > 0) ||
      highlightedPathSet.has(node.path)
    );
  }

  function nodeMatchesFilter(node: TreeNode): boolean {
    const q = treeFilterText.trim().toLowerCase();
    const textOk = !q || node.name.toLowerCase().includes(q) || node.path.toLowerCase().includes(q);
    const customOk = !onlyCustomAclTree || hasCustomAcl(node);
    if (textOk && customOk) return true;
    return node.children.some((c) => nodeMatchesFilter(c));
  }

  function renderTree(node: TreeNode, depth = 0): React.ReactNode {
    if ((treeFilterText.trim() || onlyCustomAclTree) && !nodeMatchesFilter(node)) {
      return null;
    }
    const isSel = node.path === selectedPath;
    const isHighlighted = highlightedPathSet.has(node.path);
    const isExpanded = expandedPaths.has(node.path) || Boolean(treeFilterText.trim()) || onlyCustomAclTree;
    const isLoading = loadingTreePaths.has(node.path);
    const isPureInherit = node.aclSummary.inheritFromParent && node.aclSummary.assignmentCount === 0 && node.path !== '/';
    return (
      <div key={node.path}>
        <div
          className={`tree-row ${isSel ? 'selected' : ''} ${isHighlighted ? 'highlighted' : ''} ${isPureInherit ? 'inherited-subtle' : ''}`}
          style={{ paddingLeft: `${6 + depth * 14}px` }}
          onClick={() => onSelectFolder(node.path)}
          title={node.policySummary || node.path}
        >
          <span className="tree-name">
            <button
              type="button"
              className="tree-toggle"
              onClick={(e) => {
                e.stopPropagation();
                onToggleExpand(node.path);
              }}
              title={isExpanded ? 'Inklappen' : 'Submappen laden / uitklappen'}
            >
              {isLoading ? '⏳' : isExpanded ? '▼' : '▶'}
            </button>
            <span>{node.policyRestricted ? '🔒' : '📁'}</span>
            <span>{node.name === '/' ? '/ (Root)' : node.name}</span>
            <span className="muted" style={{ fontSize: 10 }}>
              {!node.aclSummary.inheritFromParent ? '✂️' : node.aclSummary.assignmentCount > 0 ? '●' : '🔗'}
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
        {isExpanded && node.children.map((child) => renderTree(child, depth + 1))}
      </div>
    );
  }

  return (
    <div className="main-layout">
      {/* Left: Enterprise Subtree Folder Tree */}
      <aside className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Mappenstructuur</h2>
            {subtreeRoot !== '/' && (
              <div className="muted" style={{ fontSize: 11 }}>
                📌 Focus: <code>{subtreeRoot}</code>
              </div>
            )}
          </div>
          <div className="inline-form">
            {subtreeRoot !== '/' && (
              <button
                className="btn sm"
                onClick={() => onFocusSubtree('/')}
                title="Terug naar volledige boom (/)"
              >
                🔙 Root
              </button>
            )}
            <button className="btn sm" onClick={onRefreshTree} title="Vernieuw mappenboom">
              ↻
            </button>
          </div>
        </div>

        {/* Tree quick filter + exceptions-only toggle (essential for 4-8 levels deep) */}
        <div style={{ marginBottom: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
          <input
            type="text"
            value={treeFilterText}
            onChange={(e) => setTreeFilterText(e.target.value)}
            placeholder="Filter mappen in boom..."
            style={{ width: '100%' }}
          />
          <label className="inline-form" style={{ fontSize: 11, cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={onlyCustomAclTree}
              onChange={(e) => setOnlyCustomAclTree(e.target.checked)}
            />
            <span>✂️ Alleen eigen rechten / doorbroken overerving</span>
          </label>
        </div>

        {highlightedGroup && (
          <div className="hint-banner" style={{ marginBottom: 8 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <strong>📍 {highlightedGroup.name}</strong>
              <button type="button" className="btn sm" onClick={onClearHighlight}>
                ✕
              </button>
            </div>
            <div style={{ marginTop: 4, display: 'flex', flexWrap: 'wrap', gap: 3 }}>
              {highlightedGroup.paths.map((p) => (
                <button
                  key={p}
                  type="button"
                  className="path-chip"
                  onClick={() => onSelectFolder(p)}
                >
                  {p}
                </button>
              ))}
            </div>
          </div>
        )}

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
            <button className="btn primary sm" onClick={handleCreate}>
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

      {/* Right: Breadcrumbs, Selected Folder ACL, Side-by-Side Group Matrix & Role Inspector */}
      <section>
        {/* Breadcrumb bar + Subtree focus button */}
        <div className="breadcrumb-bar">
          {breadcrumbs.map((b, idx) => (
            <React.Fragment key={b.path}>
              {idx > 0 && <span className="muted">›</span>}
              <button
                type="button"
                className="breadcrumb-seg"
                onClick={() => onSelectFolder(b.path)}
              >
                {b.label}
              </button>
            </React.Fragment>
          ))}
          <span style={{ flex: 1 }} />
          {selectedPath !== subtreeRoot && (
            <button
              type="button"
              className="btn sm"
              onClick={() => onFocusSubtree(selectedPath)}
              title="Pin de mappenboom links op deze afdelingsmap"
            >
              📌 Focus op deze subtree
            </button>
          )}
          <button
            type="button"
            className="btn sm"
            onClick={onOpenGovernance}
            title="Rechten kopiëren, groep vervangen over subtree of Audit-export"
          >
            🛠️ Governance / Audit
          </button>
        </div>

        {hasUnsavedChanges && (
          <div className="banner warning">
            <span>
              ⚠️ Je hebt <strong>niet-opgeslagen wijzigingen</strong> op <code>{selectedPath}</code>.
            </span>
            <div className="inline-form">
              <button className="btn sm" onClick={onDiscardDraft}>
                ↩️ Annuleren
              </button>
              <button className="btn primary sm" onClick={() => onPersistAcl(false)}>
                💾 Opslaan
              </button>
              {acl?.nativeSyncSupported && (
                <button className="btn sm" onClick={() => onPersistAcl(true)}>
                  🔄 Opslaan + FileNet Sync
                </button>
              )}
            </div>
          </div>
        )}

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
                App State Store: <strong>{acl?.stateBackend || info?.stateBackend}</strong>
                {activeScope && (
                  <>
                    {' '}· Scope: <strong>{activeScope.label}</strong>
                  </>
                )}
              </div>
            </div>
            <div className="inline-form">
              <button className="btn sm" onClick={onPinFavorite}>
                ⭐ Favoriet
              </button>
              <button className="btn sm" onClick={onSubscribe}>
                🔔 Abonneer
              </button>
              {selectedPath !== '/' && (
                <button className="btn sm" onClick={() => onInheritDraftChange(!inheritDraft)}>
                  {inheritDraft ? '✂️ Overerving doorbreken' : '🔗 Overerving herstellen'}
                </button>
              )}
              <button className="btn primary sm" onClick={() => onPersistAcl(false)}>
                💾 Opslaan
              </button>
              {acl?.nativeSyncSupported && (
                <button className="btn sm" onClick={() => onPersistAcl(true)}>
                  🔄 Opslaan + FileNet CPE Sync
                </button>
              )}
            </div>
          </div>

          {newGranteeType === 'USER' && (
            <div className="hint-banner">
              💡 <strong>Enterprise best practice:</strong> ken rechten bij voorkeur toe aan een{' '}
              <strong>AD/ISVD-groep</strong> (RBAC/AGDLP) in plaats van individuele gebruikers, zodat
              beheer schaalbaar blijft bij 20.000+ medewerkers.
            </div>
          )}

          {/* Enterprise Async Searchable Picker (scales to 2,000 groups & 20,000 users) */}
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
              onChange={(e) => {
                const nextType = e.target.value as 'GROUP' | 'USER';
                setNewGranteeType(nextType);
                onNewGranteeChange('');
              }}
            >
              <option value="GROUP">AD/ISVD Groep</option>
              <option value="USER">Gebruiker</option>
            </select>

            <AsyncDirectoryPicker
              mode={newGranteeType}
              value={newGrantee}
              onChange={onNewGranteeChange}
              rootPath={activeScope?.rootPath || subtreeRoot || '/'}
              prefixes={activeScope?.groupPrefixes}
              suggestedItems={newGranteeType === 'GROUP' ? suggestedGroupItems : []}
              style={{ flex: 1, minWidth: 260 }}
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
            <button className="btn primary sm" onClick={addAssignmentToDraft} disabled={!newGrantee.trim()}>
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
                      <button className="btn danger sm" onClick={() => removeDraftAssignment(idx)}>
                        ✕
                      </button>
                    </td>
                  </tr>
                );
              })}
              {inheritedAssignments.length === 0 && localDraft.length === 0 && (
                <tr>
                  <td colSpan={5} className="muted">
                    Nog geen roltoewijzingen op deze map. Zoek hierboven een groep of gebruiker in de
                    async-picker.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Compact Side-by-Side Matrix of Groups on THIS Folder */}
        {previewAssignments.length > 0 && (
          <div className="card">
            <div className="card-header">
              <div>
                <h3 className="card-title">📊 Vergelijking op {selectedPath} (Groepen naast elkaar)</h3>
                <div className="muted">
                  Direct overzicht welke acties elke toegekende groep op deze map mag uitvoeren.
                </div>
              </div>
            </div>
            <table className="compact-table">
              <thead>
                <tr>
                  <th>Groep / Gebruiker</th>
                  <th>Rol</th>
                  {capabilityGroups.map((g) => (
                    <th key={g.id} title={g.label}>
                      {g.icon} {g.label.split(' ')[0]}
                    </th>
                  ))}
                  <th>DLP</th>
                </tr>
              </thead>
              <tbody>
                {previewAssignments.map((a, idx) => {
                  const role = rolesById[a.roleId];
                  const denySet = new Set(a.explicitDeny);
                  return (
                    <tr key={`cmp-${idx}`}>
                      <td>
                        <strong>{a.grantee}</strong>
                      </td>
                      <td>
                        <span
                          className="role-pill"
                          style={{ background: role?.color || '#64748b', cursor: 'pointer' }}
                          onClick={() => setInspectedRoleId(a.roleId)}
                        >
                          {role?.symbol || '●'} {role?.shortCode || a.roleId}
                        </span>
                      </td>
                      {capabilityGroups.map((g) => {
                        const total = g.capabilities.length;
                        const active = g.capabilities.filter((c) => {
                          if (denySet.has(c.id)) return false;
                          const s = role?.capabilities[c.id];
                          return s && s !== 'NONE';
                        }).length;
                        return (
                          <td key={g.id}>
                            <span
                              className={
                                active === total
                                  ? 'matrix-cell-yes'
                                  : active > 0
                                  ? 'matrix-cell-part'
                                  : 'matrix-cell-no'
                              }
                            >
                              {active === 0 ? '—' : `${active}/${total}`}
                            </span>
                          </td>
                        );
                      })}
                      <td className="muted">
                        {role && role.contentDownloadRateLimitPerMin > 0
                          ? `${role.contentDownloadRateLimitPerMin}/m`
                          : '0'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        {/* Role Action Inspector */}
        {inspectedRole && (
          <div className="card">
            <div className="card-header">
              <div className="inline-form">
                <h3 className="card-title">Actie-overzicht voor rol:</h3>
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
                <button
                  className="btn sm"
                  onClick={() => onOpenRoleEditor(inspectedRole.roleId)}
                  title="Bewerk deze rol in de Rollen-catalogus"
                >
                  ✏️ Bewerk rol
                </button>
              </div>

              <div className="inline-form">
                <div className="segmented light" title="Kies detailniveau van de rechtenmatrix">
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
            </div>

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
                      <span className="muted">{Object.keys(r.capabilities).length} acties</span>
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
                  </div>
                ))}
              </div>
            )}

            {density === 'groups' && (
              <div className="group-grid">
                {capabilityGroups.map((g) => {
                  const activeCaps = g.capabilities.filter(
                    (c) =>
                      inspectedRole.capabilities[c.id] &&
                      inspectedRole.capabilities[c.id] !== 'NONE'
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
                  {capabilityGroups.flatMap((g) =>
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
                        const fAllowed =
                          c.appliesToFolder && (scope === 'FOLDER_ONLY' || scope === 'BOTH');
                        const dAllowed =
                          c.appliesToDocument && (scope === 'DOCUMENT_ONLY' || scope === 'BOTH');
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
