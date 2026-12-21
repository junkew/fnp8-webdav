import React, { useMemo, useState } from 'react';
import type {
  AclAssignment,
  AdminContext,
  CapabilityGroupDef,
  CapabilityScope,
  DecodedFileNetBit,
  DepartmentScope,
  DirectoryGroup,
  GatewayInfo,
  NodeAclResponse,
  RoleDefinition,
  SubtreeScanResponse,
  TargetFilter,
  TreeNode,
  ViewDensity
} from '../types';
import { AsyncDirectoryPicker, type PickerItem } from './AsyncDirectoryPicker';
import { FileNetMaskBadge } from './FileNetMaskBadge';
import { NativeFileNetAclPanel } from './NativeFileNetAclPanel';

interface Props {
  info: GatewayInfo | null;
  adminContext: AdminContext | null;
  fileNetBits: DecodedFileNetBit[];
  tree: TreeNode | null;
  subtreeRoot: string;
  activeScope: DepartmentScope | null;
  subtreeScan: SubtreeScanResponse | null;
  scanningSubtree: boolean;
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
  onScanSubtree: () => Promise<void>;
  onClearHighlight: () => void;
  onToggleExpand: (path: string) => void;
  onRefreshTree: () => void;
  onCreateFolder: (parentPath: string, name: string) => Promise<void>;
  onInheritDraftChange: (v: boolean) => void;
  onLocalDraftChange: (next: AclAssignment[]) => void;
  onDiscardDraft: () => void;
  onPersistAcl: (syncNative: boolean) => Promise<void>;
  onNativeSaved: (message: string) => Promise<void>;
  onError: (message: string) => void;
  onPinFavorite: () => Promise<void>;
  onSubscribe: () => Promise<void>;
  onOpenRoleEditor: (roleId: string) => void;
  onOpenGovernance: () => void;
}

export function FolderAclTab({
  info,
  adminContext,
  fileNetBits,
  tree,
  subtreeRoot,
  activeScope,
  subtreeScan,
  scanningSubtree,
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
  onScanSubtree,
  onClearHighlight,
  onToggleExpand,
  onRefreshTree,
  onCreateFolder,
  onInheritDraftChange,
  onLocalDraftChange,
  onDiscardDraft,
  onPersistAcl,
  onNativeSaved,
  onError,
  onPinFavorite,
  onSubscribe,
  onOpenRoleEditor,
  onOpenGovernance
}: Props) {
  const [density, setDensity] = useState<ViewDensity>('groups');
  const [targetFilter, setTargetFilter] = useState<TargetFilter>('all');
  const [showGatewayPolicies, setShowGatewayPolicies] = useState(false);
  const [nativeSourceFilter, setNativeSourceFilter] = useState<'ALL' | 'DIRECT' | 'INHERITED' | 'DEFAULT'>('ALL');
  const [inspectedRoleId, setInspectedRoleId] = useState<string>('editor');
  const [newGranteeType, setNewGranteeType] = useState<'GROUP' | 'USER'>('GROUP');
  const [newRoleId, setNewRoleId] = useState('editor');
  const [newDepth, setNewDepth] = useState<string>('');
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

  const scannedByPath = useMemo(() => {
    const map: Record<string, { inheritParentPermissions: boolean; directCount: number; hasCustomAcl: boolean }> = {};
    if (subtreeScan?.folders) {
      for (const f of subtreeScan.folders) {
        map[f.path] = f;
      }
    }
    return map;
  }, [subtreeScan]);

  const isNativeSourceOfTruth = Boolean(acl?.nativeSourceOfTruth || adminContext?.nativeSourceOfTruth);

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
    const parsedDepth = newDepth === '' ? null : parseInt(newDepth, 10);
    const entry: AclAssignment = {
      grantee: newGrantee.trim(),
      granteeType: newGranteeType,
      roleId: newRoleId,
      extraAllow: [],
      explicitDeny: newDenyCap ? [newDenyCap] : [],
      inheritableDepth: parsedDepth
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
    const scanned = scannedByPath[node.path];
    if (scanned) {
      return scanned.hasCustomAcl || highlightedPathSet.has(node.path);
    }
    return (
      !node.aclSummary.inheritFromParent ||
      node.aclSummary.assignmentCount > 0 ||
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
    const scanned = scannedByPath[node.path];
    const effectiveInherit = scanned ? scanned.inheritParentPermissions : node.aclSummary.inheritFromParent;
    const effectiveDirectCount = scanned ? scanned.directCount : node.aclSummary.assignmentCount;
    const isPureInherit = effectiveInherit && effectiveDirectCount === 0 && node.path !== '/';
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
              {!effectiveInherit ? '✂️' : effectiveDirectCount > 0 ? `●${effectiveDirectCount}` : '🔗'}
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
          {isNativeSourceOfTruth && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <button
                type="button"
                className="btn sm"
                disabled={scanningSubtree}
                onClick={onScanSubtree}
                title="Haalt on-demand via één FileNet INSUBFOLDER-query alle afwijkende rechten in deze subtree op"
              >
                {scanningSubtree ? '⏳ Scannen in FileNet...' : '🔎 Scan subtree in FileNet'}
              </button>
              {subtreeScan && (
                <div className="muted" style={{ fontSize: 10 }}>
                  ✅ {subtreeScan.scannedFolderCount} mappen ·{' '}
                  <strong>{subtreeScan.customAclFolderCount}</strong> eigen rechten ·{' '}
                  <strong>{subtreeScan.brokenInheritanceCount}</strong> doorbroken
                </div>
              )}
            </div>
          )}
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

        {acl?.nativeSourceOfTruth && acl?.nativeAcl ? (
          <NativeFileNetAclPanel
            selectedPath={selectedPath}
            acl={acl}
            adminContext={adminContext}
            activeScope={activeScope}
            subtreeRoot={subtreeRoot}
            roles={roles}
            fileNetBits={fileNetBits}
            suggestedGroupItems={suggestedGroupItems}
            newGrantee={newGrantee}
            onNewGranteeChange={onNewGranteeChange}
            onPinFavorite={onPinFavorite}
            onSubscribe={onSubscribe}
            onSaved={onNativeSaved}
            onError={onError}
          />
        ) : (
        <>
        {hasUnsavedChanges && (
          <div className="banner warning">
            <span>
              ⚠️ Je hebt <strong>niet-opgeslagen wijzigingen</strong> op <code>{selectedPath}</code>.
            </span>
            <div className="inline-form">
              <button className="btn sm" onClick={onDiscardDraft}>
                ↩️ Annuleren
              </button>
              {acl?.nativeSyncSupported ? (
                <>
                  <button className="btn primary sm" onClick={() => onPersistAcl(true)}>
                    💾 Opslaan naar FileNet CPE
                  </button>
                  <button className="btn sm" onClick={() => onPersistAcl(false)}>
                    Alleen Gateway-concept
                  </button>
                </>
              ) : (
                <button className="btn primary sm" onClick={() => onPersistAcl(false)}>
                  💾 Opslaan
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
              {acl?.nativeSyncSupported ? (
                <>
                  <button
                    className="btn primary sm"
                    onClick={() => onPersistAcl(true)}
                    title="Sla op én schrijf direct naar FileNet CPE (bron van waarheid)"
                  >
                    💾 Opslaan naar FileNet CPE
                  </button>
                  <button
                    className="btn sm"
                    onClick={() => onPersistAcl(false)}
                    title="Alleen opslaan in lokale Gateway-state zonder FileNet CPE te wijzigen"
                  >
                    Alleen concept
                  </button>
                </>
              ) : (
                <button className="btn primary sm" onClick={() => onPersistAcl(false)}>
                  💾 Opslaan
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
              value={newDepth}
              onChange={(e) => setNewDepth(e.target.value)}
              title="FileNet InheritableDepth: hoe ver deze toewijzing doorwerkt onder deze map"
            >
              <option value="">Toepassing: Auto (rol)</option>
              <option value="-1">Hele boom (-1)</option>
              <option value="0">Alleen deze map (0)</option>
              <option value="1">Map + directe inhoud (1)</option>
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
                <th>FileNet Bitmask (hover voor details)</th>
                <th>Diepte / Uitzonderingen</th>
                <th>Bron</th>
                <th style={{ width: 64 }}>Actie</th>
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
                      <FileNetMaskBadge
                        mask={role?.decodedDocumentMask || role?.decodedFolderMask}
                        depthLabel={a.inheritableDepthLabel || formatDepthShort(a.inheritableDepth)}
                        compact
                      />
                    </td>
                    <td>
                      <span className="picker-badge">{formatDepthShort(a.inheritableDepth)}</span>{' '}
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
                      <FileNetMaskBadge
                        mask={role?.decodedDocumentMask || role?.decodedFolderMask}
                        depthLabel={a.inheritableDepthLabel || formatDepthShort(a.inheritableDepth)}
                        compact
                      />
                    </td>
                    <td>
                      <span className="picker-badge">{formatDepthShort(a.inheritableDepth)}</span>{' '}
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
                  <td colSpan={6} className="muted">
                    Nog geen Gateway-roltoewijzingen op deze map. Bekijk hieronder de live FileNet
                    CPE rechten of ken hierboven een groep toe.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Live FileNet CPE ACL (Source of Truth) + Drift Detection */}
        {acl?.nativeAcl && (
          <div className="card">
            <div className="card-header">
              <div>
                <div className="inline-form">
                  <h3 className="card-title">
                    🏛️ Live FileNet CPE Rechten (Bron van waarheid · {acl.nativeAcl.objectType})
                  </h3>
                  {acl.drift && (
                    <span
                      className={`drift-badge ${
                        acl.drift.status === 'IN_SYNC'
                          ? 'ok'
                          : acl.drift.status === 'NATIVE_ONLY'
                          ? 'info'
                          : 'warn'
                      }`}
                    >
                      {formatDriftLabel(acl.drift.status)}
                    </span>
                  )}
                </div>
                <div className="muted">
                  Rechtstreeks gelezen uit FileNet ObjectStore (incl. ACCE-rechten). Hover over een
                  bitmask voor de leesbare rechten-breakdown.
                </div>
              </div>
              <div className="segmented light">
                <button
                  className={nativeSourceFilter === 'ALL' ? 'active' : ''}
                  onClick={() => setNativeSourceFilter('ALL')}
                >
                  Alle ({acl.nativeAcl.permissions.length})
                </button>
                <button
                  className={nativeSourceFilter === 'DIRECT' ? 'active' : ''}
                  onClick={() => setNativeSourceFilter('DIRECT')}
                >
                  ● Direct ({acl.drift?.directNativeCount ?? 0})
                </button>
                <button
                  className={nativeSourceFilter === 'INHERITED' ? 'active' : ''}
                  onClick={() => setNativeSourceFilter('INHERITED')}
                >
                  ↓ Geërfd ({acl.drift?.inheritedNativeCount ?? 0})
                </button>
                <button
                  className={nativeSourceFilter === 'DEFAULT' ? 'active' : ''}
                  onClick={() => setNativeSourceFilter('DEFAULT')}
                >
                  ⚙️ Standaard ({acl.drift?.defaultNativeCount ?? 0})
                </button>
              </div>
            </div>

            {acl.drift &&
              (acl.drift.missingInNative.length > 0 || acl.drift.extraInNative.length > 0) && (
                <div className="hint-banner" style={{ marginBottom: 8 }}>
                  {acl.drift.missingInNative.length > 0 && (
                    <div>
                      ⚠️ <strong>Nog niet in FileNet CPE (wel in Gateway):</strong>{' '}
                      {acl.drift.missingInNative.join(', ')} — klik op{' '}
                      <strong>💾 Opslaan naar FileNet CPE</strong> om te synchroniseren.
                    </div>
                  )}
                  {acl.drift.extraInNative.length > 0 && (
                    <div>
                      🏛️ <strong>Direct in FileNet CPE / ACCE gezet:</strong>{' '}
                      {acl.drift.extraInNative.join(', ')}
                    </div>
                  )}
                </div>
              )}

            <table className="compact-table">
              <thead>
                <tr>
                  <th>FileNet Principal (Grantee)</th>
                  <th>Type</th>
                  <th>FileNet AccessMask (hover voor alle bits)</th>
                  <th>Toepassing (Depth)</th>
                  <th>Herkomst</th>
                </tr>
              </thead>
              <tbody>
                {acl.nativeAcl.permissions
                  .filter((p) => {
                    if (nativeSourceFilter === 'ALL') return true;
                    if (nativeSourceFilter === 'DEFAULT') {
                      return p.sourceCategory !== 'DIRECT' && p.sourceCategory !== 'INHERITED';
                    }
                    return p.sourceCategory === nativeSourceFilter;
                  })
                  .map((p, idx) => {
                    const isDeny = p.accessType.toUpperCase().includes('DENY');
                    return (
                      <tr key={`nat-${idx}`}>
                        <td>
                          <strong>{p.granteeName}</strong>
                        </td>
                        <td>
                          {isDeny ? (
                            <span className="deny-pill">⛔ DENY</span>
                          ) : (
                            <span className="status-pill active">✅ ALLOW</span>
                          )}
                        </td>
                        <td>
                          <FileNetMaskBadge
                            mask={p.decodedMask}
                            depthLabel={p.depthLabel}
                            sourceLabel={p.sourceLabel}
                            accessType={p.accessType}
                          />
                        </td>
                        <td className="muted">{p.depthLabel}</td>
                        <td className="muted">{p.sourceLabel}</td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          </div>
        )}
        </>
        )}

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

        {/* Role Action Inspector (Cleanly separated: FileNet Native 12 vs Gateway Policies) */}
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
                <label className="inline-form" style={{ fontSize: 11, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={showGatewayPolicies}
                    onChange={(e) => setShowGatewayPolicies(e.target.checked)}
                  />
                  <span>⚡ Toon ook Gateway-policies</span>
                </label>

                <div className="segmented light" title="Kies detailniveau van de rechtenmatrix">
                  <button
                    className={density === 'compact' ? 'active' : ''}
                    onClick={() => setDensity('compact')}
                  >
                    8 Rollen
                  </button>
                  <button
                    className={density === 'groups' ? 'active' : ''}
                    onClick={() => setDensity('groups')}
                  >
                    FileNet Rechten
                  </button>
                  <button
                    className={density === 'expert' ? 'active' : ''}
                    onClick={() => setDensity('expert')}
                  >
                    Tabel + Bits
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

            {/* Live decoded FileNet Folder & Document bitmasks for inspectedRole */}
            <div
              className="inline-form"
              style={{
                background: 'var(--surface-muted)',
                padding: '7px 10px',
                borderRadius: 8,
                marginBottom: 10
              }}
            >
              <span className="muted" style={{ fontWeight: 600 }}>
                🏛️ Effectieve FileNet CPE Bitmasks (hover voor alle rechten):
              </span>
              <FileNetMaskBadge mask={inspectedRole.decodedFolderMask} prefixLabel="📁 Folder" />
              <FileNetMaskBadge mask={inspectedRole.decodedDocumentMask} prefixLabel="📄 Document" />
              <span className="muted" style={{ marginLeft: 'auto', fontSize: 11 }}>
                ⚡ Gateway DLP:{' '}
                <strong>
                  {inspectedRole.contentDownloadRateLimitPerMin > 0
                    ? `${inspectedRole.contentDownloadRateLimitPerMin} docs/min`
                    : '⛔ 0/min'}
                </strong>
              </span>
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
                      <span className="muted">
                        ⬇️ {r.contentDownloadRateLimitPerMin > 0 ? `${r.contentDownloadRateLimitPerMin}/m` : '0/m'}
                      </span>
                    </div>
                    <div className="muted" style={{ marginBottom: 8 }}>
                      {r.description}
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                      <FileNetMaskBadge mask={r.decodedFolderMask} prefixLabel="📁" compact />
                      <FileNetMaskBadge mask={r.decodedDocumentMask} prefixLabel="📄" compact />
                    </div>
                  </div>
                ))}
              </div>
            )}

            {density === 'groups' && (
              <>
                <div className="group-grid">
                  {capabilityGroups.map((g) => {
                    const visibleCaps = g.capabilities.filter(
                      (c) => showGatewayPolicies || c.fileNetNative !== false
                    );
                    if (visibleCaps.length === 0) return null;
                    const activeCaps = visibleCaps.filter(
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
                            {activeCaps.length}/{visibleCaps.length}
                          </span>
                        </div>
                        {visibleCaps.map((c) => {
                          const scope = inspectedRole.capabilities[c.id] || 'NONE';
                          return (
                            <div
                              key={c.id}
                              style={{
                                display: 'flex',
                                justifyContent: 'space-between',
                                alignItems: 'center',
                                gap: 6,
                                fontSize: 12,
                                padding: '3px 0'
                              }}
                              title={c.fileNetRightsSummary || c.description}
                            >
                              <span style={{ opacity: scope === 'NONE' ? 0.45 : 1 }}>
                                {c.label}{' '}
                                {c.fileNetNative === false && (
                                  <span className="layer-badge gateway">⚡ Gateway</span>
                                )}
                              </span>
                              <span>{formatScopeBadge(scope)}</span>
                            </div>
                          );
                        })}
                      </div>
                    );
                  })}
                </div>
                {!showGatewayPolicies && (
                  <div className="muted" style={{ marginTop: 8, fontSize: 11 }}>
                    🏛️ Toont de <strong>12 directe FileNet CPE rechten</strong> (1-op-1 op
                    AccessRight-bitmasks). Vink <em>⚡ Toon ook Gateway-policies</em> aan om
                    aanvullende Gateway-beperkingen (download-DLP, delen, zwartlakken, App State)
                    te zien.
                  </div>
                )}
              </>
            )}

            {density === 'expert' && (
              <table className="compact-table">
                <thead>
                  <tr>
                    <th>Laag</th>
                    <th>Actie</th>
                    <th>📁 Folder</th>
                    <th>📄 Document</th>
                    <th>FileNet AccessRight(s) (hover)</th>
                  </tr>
                </thead>
                <tbody>
                  {capabilityGroups.flatMap((g) =>
                    g.capabilities
                      .filter((c) => showGatewayPolicies || c.fileNetNative !== false)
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
                            <td>
                              {c.fileNetNative !== false ? (
                                <span className="layer-badge filenet">🏛️ FileNet</span>
                              ) : (
                                <span className="layer-badge gateway">⚡ Gateway</span>
                              )}
                            </td>
                            <td>
                              <strong>{c.label}</strong>
                              <div className="muted">{c.description}</div>
                            </td>
                            <td>{!c.appliesToFolder ? '—' : fAllowed ? '✅' : '❌'}</td>
                            <td>{!c.appliesToDocument ? '—' : dAllowed ? '✅' : '❌'}</td>
                            <td>
                              {c.fileNetAccessMask > 0 && c.decodedMask ? (
                                <FileNetMaskBadge mask={c.decodedMask} compact />
                              ) : (
                                <span className="muted">{c.fileNetRightsSummary || '0x0'}</span>
                              )}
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

function formatDepthShort(depth?: number | null): string {
  if (depth === 0) return 'Alleen map (0)';
  if (depth === 1) return 'Directe inhoud (1)';
  if (depth === -1) return 'Hele boom (-1)';
  return 'Auto (rol)';
}

function formatDriftLabel(status: string): string {
  switch (status) {
    case 'IN_SYNC':
      return '🟢 In sync met FileNet CPE';
    case 'NATIVE_ONLY':
      return '🏛️ Direct in FileNet (ACCE)';
    case 'GATEWAY_ONLY':
      return '🟡 Alleen in Gateway (nog niet gesynct)';
    case 'DRIFT_DETECTED':
      return '🟡 Afwijking t.o.v. FileNet CPE';
    default:
      return status;
  }
}
