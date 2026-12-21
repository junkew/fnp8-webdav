import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../api';
import type {
  AdminContext,
  DecodedFileNetBit,
  DepartmentScope,
  FolderPolicyResponse,
  LinkDocumentsResponse,
  NativePermissionEntry,
  NodeAclResponse,
  RoleDefinition
} from '../types';
import { AsyncDirectoryPicker, type PickerItem } from './AsyncDirectoryPicker';
import { FileNetMaskBadge } from './FileNetMaskBadge';

export interface EditableDirectEntry {
  key: string;
  granteeName: string;
  granteeType: string;
  accessType: 'ALLOW' | 'DENY';
  accessMask: number;
  inheritableDepth: number;
  editableByCaller: boolean;
  isSystemPrincipal: boolean;
  original?: NativePermissionEntry;
}

interface Props {
  selectedPath: string;
  acl: NodeAclResponse;
  adminContext: AdminContext | null;
  activeScope: DepartmentScope | null;
  subtreeRoot: string;
  roles: RoleDefinition[];
  fileNetBits: DecodedFileNetBit[];
  suggestedGroupItems: PickerItem[];
  newGrantee: string;
  onNewGranteeChange: (val: string) => void;
  onPinFavorite: () => Promise<void>;
  onSubscribe: () => Promise<void>;
  onSaved: (message: string) => Promise<void>;
  onError: (msg: string) => void;
}

const SPECIAL_PRINCIPALS = [
  { value: '#AUTHENTICATED-USERS', label: '#AUTHENTICATED-USERS (Alle ingelogde gebruikers)' },
  { value: '#CREATOR-OWNER', label: '#CREATOR-OWNER (Maker / Eigenaar)' },
  { value: '#REALM-USERS', label: '#REALM-USERS (Alle LDAP-gebruikers)' }
];

function computeRoleMask(role: RoleDefinition | undefined, depth: number): number {
  if (!role) return 0;
  const fMask = role.fileNetFolderMask ?? 0;
  const dMask = role.fileNetDocumentMask ?? 0;
  return depth !== 0 ? fMask | dMask : fMask;
}

function matchRoleForMask(
  mask: number,
  depth: number,
  roles: RoleDefinition[]
): RoleDefinition | null {
  if (!mask) return null;
  for (const r of roles) {
    const fMask = r.fileNetFolderMask ?? 0;
    const dMask = r.fileNetDocumentMask ?? 0;
    const combined = fMask | dMask;
    if ((depth !== 0 && mask === combined && combined !== 0) || (mask === fMask && fMask !== 0) || (mask === combined && combined !== 0)) {
      return r;
    }
  }
  return null;
}

export function NativeFileNetAclPanel({
  selectedPath,
  acl,
  adminContext,
  activeScope,
  subtreeRoot,
  roles,
  fileNetBits,
  suggestedGroupItems,
  newGrantee,
  onNewGranteeChange,
  onPinFavorite,
  onSubscribe,
  onSaved,
  onError
}: Props) {
  const nativeAcl = acl.nativeAcl!;
  const isCentralAdmin = Boolean(acl.isCentralAdmin ?? adminContext?.isCentralAdmin);
  const callerCanEdit = Boolean(acl.callerCanEdit ?? isCentralAdmin);
  const groupsOnly = !isCentralAdmin && Boolean(acl.callerScopeGroupsOnly);

  const [inheritDraft, setInheritDraft] = useState<boolean>(
    nativeAcl.inheritParentPermissions !== false
  );
  const [directDraft, setDirectDraft] = useState<EditableDirectEntry[]>([]);
  const [sourceFilter, setSourceFilter] = useState<'ALL' | 'DIRECT' | 'INHERITED' | 'DEFAULT'>('ALL');
  const [reason, setReason] = useState('');
  const [saving, setSaving] = useState(false);

  // Break inheritance choice dialog
  const [breakPromptOpen, setBreakPromptOpen] = useState(false);

  // Add new direct permission controls
  const [addType, setAddType] = useState<'GROUP' | 'USER' | 'SPECIAL'>('GROUP');
  const [specialPrincipal, setSpecialPrincipal] = useState('#AUTHENTICATED-USERS');
  const [addAccessType, setAddAccessType] = useState<'ALLOW' | 'DENY'>('ALLOW');
  const [addRoleId, setAddRoleId] = useState<string>('editor');
  const [addDepth, setAddDepth] = useState<number>(-1);
  const [customMaskDraft, setCustomMaskDraft] = useState<number>(0);

  // Inline custom bitmask editor modal for an existing or new row
  const [bitEditorTargetKey, setBitEditorTargetKey] = useState<string | null>(null);

  // SecurityFolder linker panel
  const [linkOpen, setLinkOpen] = useState(false);
  const [linkRecursive, setLinkRecursive] = useState(false);
  const [linkBusy, setLinkBusy] = useState(false);
  const [linkResult, setLinkResult] = useState<LinkDocumentsResponse | null>(null);

  // Layer 2: Gateway Policy panel
  const [policy, setPolicy] = useState<FolderPolicyResponse | null>(null);
  const [polAllowFiles, setPolAllowFiles] = useState(true);
  const [polAllowSubfolders, setPolAllowSubfolders] = useState(true);
  const [polBlockDownload, setPolBlockDownload] = useState(false);
  const [polMaxMb, setPolMaxMb] = useState(0);
  const [polExtCsv, setPolExtCsv] = useState('');
  const [polReason, setPolReason] = useState('');
  const [polSaving, setPolSaving] = useState(false);

  // Hydrate direct draft whenever selected folder's live FileNet ACL changes
  useEffect(() => {
    setInheritDraft(nativeAcl.inheritParentPermissions !== false);
    const initialDirect: EditableDirectEntry[] = nativeAcl.permissions
      .filter((p) => p.sourceCategory === 'DIRECT')
      .map((p, idx) => ({
        key: `${p.granteeName}-${p.accessType}-${idx}-${Date.now()}`,
        granteeName: p.granteeName,
        granteeType: p.granteeType || 'GROUP',
        accessType: p.accessType.toUpperCase().includes('DENY') ? 'DENY' : 'ALLOW',
        accessMask: p.accessMask,
        inheritableDepth: p.inheritableDepth,
        editableByCaller: p.editableByCaller !== false && callerCanEdit,
        isSystemPrincipal: Boolean(p.isSystemPrincipal),
        original: p
      }));
    setDirectDraft(initialDirect);
    setBreakPromptOpen(false);
    setBitEditorTargetKey(null);
    setLinkResult(null);
  }, [selectedPath, nativeAcl, callerCanEdit]);

  // Load Layer-2 Gateway Policy for the selected folder
  useEffect(() => {
    let active = true;
    api
      .getFolderPolicy(selectedPath)
      .then((res) => {
        if (!active) return;
        setPolicy(res);
        setPolAllowFiles(res.allowFiles);
        setPolAllowSubfolders(res.allowSubfolders);
        setPolBlockDownload(Boolean(res.blockDownload));
        setPolMaxMb(res.maxFileSizeMb || 0);
        setPolExtCsv((res.allowedExtensions || []).join(', '));
        setPolReason(res.reason || '');
      })
      .catch(() => {
        if (active) setPolicy(null);
      });
    return () => {
      active = false;
    };
  }, [selectedPath]);

  const inheritedPerms = useMemo(
    () => (inheritDraft ? nativeAcl.permissions.filter((p) => p.sourceCategory === 'INHERITED') : []),
    [nativeAcl.permissions, inheritDraft]
  );

  const defaultPerms = useMemo(
    () =>
      nativeAcl.permissions.filter(
        (p) => p.sourceCategory !== 'DIRECT' && p.sourceCategory !== 'INHERITED'
      ),
    [nativeAcl.permissions]
  );

  const isDirty = useMemo(() => {
    if (inheritDraft !== (nativeAcl.inheritParentPermissions !== false)) return true;
    const origDirect = nativeAcl.permissions
      .filter((p) => p.sourceCategory === 'DIRECT')
      .map((p) => ({
        g: p.granteeName,
        t: p.accessType.toUpperCase().includes('DENY') ? 'DENY' : 'ALLOW',
        m: p.accessMask,
        d: p.inheritableDepth
      }));
    const curDirect = directDraft.map((e) => ({
      g: e.granteeName,
      t: e.accessType,
      m: e.accessMask,
      d: e.inheritableDepth
    }));
    return JSON.stringify(origDirect) !== JSON.stringify(curDirect);
  }, [inheritDraft, directDraft, nativeAcl]);

  const effectivePrefixes = useMemo(() => {
    if (!isCentralAdmin && acl.callerScopePrefixes && acl.callerScopePrefixes.length > 0) {
      return acl.callerScopePrefixes;
    }
    return activeScope?.groupPrefixes;
  }, [isCentralAdmin, acl.callerScopePrefixes, activeScope]);

  function handleBreakInheritance(copyInherited: boolean) {
    if (copyInherited) {
      const existingKeys = new Set(
        directDraft.map((e) => `${e.granteeName.toLowerCase()}|${e.accessType}|${e.accessMask}`)
      );
      const copied: EditableDirectEntry[] = [];
      nativeAcl.permissions
        .filter((p) => p.sourceCategory === 'INHERITED')
        .forEach((p, idx) => {
          const accType: 'ALLOW' | 'DENY' = p.accessType.toUpperCase().includes('DENY')
            ? 'DENY'
            : 'ALLOW';
          const dedup = `${p.granteeName.toLowerCase()}|${accType}|${p.accessMask}`;
          if (!existingKeys.has(dedup)) {
            existingKeys.add(dedup);
            copied.push({
              key: `copied-${idx}-${Date.now()}`,
              granteeName: p.granteeName,
              granteeType: p.granteeType || 'GROUP',
              accessType: accType,
              accessMask: p.accessMask,
              inheritableDepth: p.inheritableDepth,
              editableByCaller: isCentralAdmin || !p.isSystemPrincipal,
              isSystemPrincipal: Boolean(p.isSystemPrincipal),
              original: p
            });
          }
        });
      setDirectDraft((prev) => [...prev, ...copied]);
    }
    setInheritDraft(false);
    setBreakPromptOpen(false);
  }

  function handleAddDirectEntry() {
    const grantee = addType === 'SPECIAL' ? specialPrincipal : newGrantee.trim();
    if (!grantee) return;
    let mask: number;
    if (addRoleId === '__custom__') {
      mask = customMaskDraft;
    } else {
      const role = roles.find((r) => r.roleId === addRoleId);
      mask = computeRoleMask(role, addDepth);
    }
    if (!mask) {
      onError('Selecteer een rol-sjabloon of minstens één FileNet bitmask-recht.');
      return;
    }
    setDirectDraft((prev) => [
      ...prev,
      {
        key: `new-${Date.now()}-${Math.random()}`,
        granteeName: grantee,
        granteeType: addType === 'USER' ? 'USER' : 'GROUP',
        accessType: addAccessType,
        accessMask: mask,
        inheritableDepth: addDepth,
        editableByCaller: true,
        isSystemPrincipal: grantee.startsWith('#')
      }
    ]);
    if (addType !== 'SPECIAL') {
      onNewGranteeChange('');
    }
  }

  function updateEntry(key: string, patch: Partial<EditableDirectEntry>) {
    setDirectDraft((prev) => prev.map((e) => (e.key === key ? { ...e, ...patch } : e)));
  }

  function removeEntry(key: string) {
    setDirectDraft((prev) => prev.filter((e) => e.key !== key));
  }

  async function handleSaveToFileNet() {
    try {
      setSaving(true);
      await api.saveDirectNativeAcl({
        path: selectedPath,
        inheritParentPermissions: inheritDraft,
        directPermissions: directDraft.map((e) => ({
          granteeName: e.granteeName,
          granteeType: e.granteeType,
          accessType: e.accessType,
          accessMask: e.accessMask,
          inheritableDepth: e.inheritableDepth
        })),
        reason: reason.trim()
      });
      setReason('');
      await onSaved(`FileNet CPE rechten direct opgeslagen op '${selectedPath}' (Audit vastgelegd).`);
    } catch (e) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }

  async function runLinkDocuments(dryRun: boolean) {
    try {
      setLinkBusy(true);
      const res = await api.linkDocumentsToSecurityFolder({
        path: selectedPath,
        recursive: linkRecursive,
        dryRun,
        reason: reason.trim()
      });
      setLinkResult(res);
      if (!dryRun) {
        await onSaved(
          `${res.linkedNow} document(en) gekoppeld aan mapbeveiliging (SecurityFolder) op '${selectedPath}'.`
        );
      }
    } catch (e) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setLinkBusy(false);
    }
  }

  async function handleSavePolicy() {
    try {
      setPolSaving(true);
      const res = await api.saveFolderPolicy({
        path: selectedPath,
        allowFiles: polAllowFiles,
        allowSubfolders: polAllowSubfolders,
        allowedExtensionsCsv: polExtCsv,
        blockDownload: polBlockDownload,
        maxFileSizeMb: polMaxMb,
        reason: polReason,
        auditReason: reason.trim()
      });
      setPolicy(res.policy);
      await onSaved(`Gateway-beleid (Laag 2) opgeslagen voor '${selectedPath}'.`);
    } catch (e) {
      onError(e instanceof Error ? e.message : String(e));
    } finally {
      setPolSaving(false);
    }
  }

  const editingBitEntry = bitEditorTargetKey
    ? directDraft.find((e) => e.key === bitEditorTargetKey) || null
    : null;

  return (
    <>
      {isDirty && (
        <div className="banner warning">
          <span>
            ⚠️ Je hebt <strong>niet-opgeslagen FileNet CPE wijzigingen</strong> op{' '}
            <code>{selectedPath}</code>.
          </span>
          <div className="inline-form">
            <button
              className="btn sm"
              onClick={() => {
                setInheritDraft(nativeAcl.inheritParentPermissions !== false);
                const reset = nativeAcl.permissions
                  .filter((p) => p.sourceCategory === 'DIRECT')
                  .map((p, idx) => ({
                    key: `reset-${idx}-${Date.now()}`,
                    granteeName: p.granteeName,
                    granteeType: p.granteeType || 'GROUP',
                    accessType: (p.accessType.toUpperCase().includes('DENY') ? 'DENY' : 'ALLOW') as
                      | 'ALLOW'
                      | 'DENY',
                    accessMask: p.accessMask,
                    inheritableDepth: p.inheritableDepth,
                    editableByCaller: p.editableByCaller !== false && callerCanEdit,
                    isSystemPrincipal: Boolean(p.isSystemPrincipal),
                    original: p
                  }));
                setDirectDraft(reset);
              }}
            >
              ↩️ Annuleren
            </button>
            <button
              className="btn primary sm"
              disabled={saving || !callerCanEdit}
              onClick={handleSaveToFileNet}
            >
              {saving ? 'Opslaan...' : '💾 Opslaan naar FileNet CPE'}
            </button>
          </div>
        </div>
      )}

      {/* LAYER 1: Unified Live FileNet CPE Source-of-Truth Card */}
      <div className="card">
        <div className="card-header">
          <div>
            <div className="inline-form">
              <h2 className="card-title">
                🏛️ {selectedPath}{' '}
                <span className="muted" style={{ fontWeight: 500 }}>
                  (
                  {inheritDraft
                    ? '🔗 Erft rechten van bovenliggende map'
                    : '✂️ Overerving doorbroken'}
                  )
                </span>
              </h2>
              <span className="layer-badge filenet">Laag 1 · FileNet CPE (Enkele waarheid)</span>
              {isCentralAdmin ? (
                <span className="status-pill active">👑 Centraal beheerder</span>
              ) : callerCanEdit ? (
                <span className="status-pill unmapped">
                  🏢 Afdelingsbeheerder ({acl.callerScopeId})
                </span>
              ) : (
                <span className="status-pill config-only">👁️ Alleen-lezen</span>
              )}
            </div>
            <div className="muted" style={{ marginTop: 2 }}>
              Object: <strong>{nativeAcl.objectType}</strong>
              {nativeAcl.owner && (
                <>
                  {' '}
                  · Owner: <code>{nativeAcl.owner}</code>
                </>
              )}
              {nativeAcl.securityFolderPath && (
                <>
                  {' '}
                  · SecurityFolder: <code>{nativeAcl.securityFolderPath}</code>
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
            {callerCanEdit && (
              <button
                className="btn sm"
                onClick={() => {
                  setLinkOpen(!linkOpen);
                  if (!linkOpen && !linkResult) runLinkDocuments(true);
                }}
                title="Koppel bestaande documenten in deze map aan mapbeveiliging (SecurityFolder)"
              >
                🔗 Documenten koppelen
              </button>
            )}
            {callerCanEdit && selectedPath !== '/' && (
              <button
                className="btn sm"
                onClick={() => {
                  if (inheritDraft) {
                    setBreakPromptOpen(true);
                  } else {
                    setInheritDraft(true);
                  }
                }}
              >
                {inheritDraft ? '✂️ Overerving doorbreken' : '🔗 Overerving herstellen'}
              </button>
            )}
          </div>
        </div>

        {/* Break Inheritance Choice Dialog */}
        {breakPromptOpen && (
          <div className="banner warning" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>
            <div>
              <strong>✂️ Overerving doorbreken op {selectedPath} (InheritParentPermissions = false)</strong>
              <div style={{ fontWeight: 400, marginTop: 2 }}>
                Wat wil je doen met de <strong>{inheritedPerms.length}</strong> huidige geërfde
                rechten van bovenliggende mappen?
              </div>
            </div>
            <div className="inline-form" style={{ marginTop: 6 }}>
              <button
                className="btn primary sm"
                onClick={() => handleBreakInheritance(true)}
              >
                ✅ Kopieer geërfde rechten als directe rechten (veilig, aanbevolen)
              </button>
              <button className="btn danger sm" onClick={() => handleBreakInheritance(false)}>
                🧹 Verwijder alle geërfde rechten direct (schone lei)
              </button>
              <button className="btn sm" onClick={() => setBreakPromptOpen(false)}>
                Annuleren
              </button>
            </div>
          </div>
        )}

        {/* SecurityFolder Linker Drawer */}
        {linkOpen && (
          <div className="group-card" style={{ marginBottom: 12, background: '#f8fafc' }}>
            <div className="card-header" style={{ marginBottom: 6 }}>
              <strong>🔗 Bestaande documenten koppelen aan mapbeveiliging (SecurityFolder)</strong>
              <button className="btn sm" onClick={() => setLinkOpen(false)}>
                ✕
              </button>
            </div>
            <div className="muted" style={{ marginBottom: 8 }}>
              Nieuwe uploads via de Gateway krijgen automatisch <code>DEFINE_SECURITY_PARENTAGE</code>.
              Met deze actie trek je oudere documenten gelijk zodat ze live de rechten van deze map
              erven.
            </div>
            <div className="inline-form" style={{ marginBottom: 8 }}>
              <label className="inline-form" style={{ cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={linkRecursive}
                  onChange={(e) => setLinkRecursive(e.target.checked)}
                />
                <span>Ook submappen meenemen (recursief)</span>
              </label>
              <button
                className="btn sm"
                disabled={linkBusy}
                onClick={() => runLinkDocuments(true)}
              >
                {linkBusy ? 'Scannen...' : '👁️ Dry-run controle'}
              </button>
              <button
                className="btn primary sm"
                disabled={linkBusy || !linkResult || linkResult.needsLinking === 0}
                onClick={() => runLinkDocuments(false)}
              >
                🔗 Koppel {linkResult?.needsLinking ?? 0} document(en)
              </button>
            </div>
            {linkResult && (
              <div style={{ fontSize: 12 }}>
                <strong>{linkResult.dryRun ? '👁️ Dry-run:' : '✅ Uitgevoerd:'}</strong>{' '}
                {linkResult.foldersScanned} map(pen) gescand ·{' '}
                <strong>{linkResult.totalDocuments}</strong> document(en) totaal ·{' '}
                <span style={{ color: '#059669' }}>{linkResult.alreadyLinked} al gekoppeld</span> ·{' '}
                <span style={{ color: '#d97706' }}>{linkResult.needsLinking} te koppelen</span>
                {!linkResult.dryRun && (
                  <>
                    {' '}
                    · <strong>{linkResult.linkedNow} nu gekoppeld</strong>
                  </>
                )}
                {linkResult.samples.length > 0 && (
                  <ul style={{ margin: '6px 0 0 18px', padding: 0, fontSize: 11 }}>
                    {linkResult.samples.slice(0, 8).map((s, idx) => (
                      <li key={idx}>
                        <code>{s.folderPath}</code> / <strong>{s.documentName}</strong>{' '}
                        <span className="muted">
                          (was: {s.previousSecurityFolder || 'geen SecurityFolder'})
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        )}

        {/* Add Direct FileNet CPE Permission Bar */}
        {callerCanEdit && (
          <>
            {addType === 'USER' && (
              <div className="hint-banner" style={{ marginBottom: 8 }}>
                💡 <strong>Enterprise best practice:</strong> ken rechten bij voorkeur toe aan een{' '}
                <strong>AD/ISVD-groep</strong> i.p.v. individuele gebruikers bij 20.000+ medewerkers.
              </div>
            )}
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
                value={addType}
                onChange={(e) => {
                  setAddType(e.target.value as 'GROUP' | 'USER' | 'SPECIAL');
                  onNewGranteeChange('');
                }}
              >
                <option value="GROUP">AD/ISVD Groep</option>
                {!groupsOnly && <option value="USER">Gebruiker</option>}
                {isCentralAdmin && <option value="SPECIAL">Speciale FileNet-groep</option>}
              </select>

              {addType === 'SPECIAL' ? (
                <select
                  value={specialPrincipal}
                  onChange={(e) => setSpecialPrincipal(e.target.value)}
                  style={{ flex: 1, minWidth: 220 }}
                >
                  {SPECIAL_PRINCIPALS.map((sp) => (
                    <option key={sp.value} value={sp.value}>
                      {sp.label}
                    </option>
                  ))}
                </select>
              ) : (
                <AsyncDirectoryPicker
                  mode={addType}
                  value={newGrantee}
                  onChange={onNewGranteeChange}
                  rootPath={activeScope?.rootPath || subtreeRoot || '/'}
                  prefixes={effectivePrefixes}
                  suggestedItems={addType === 'GROUP' ? suggestedGroupItems : []}
                  style={{ flex: 1, minWidth: 240 }}
                />
              )}

              <select
                value={addAccessType}
                onChange={(e) => setAddAccessType(e.target.value as 'ALLOW' | 'DENY')}
              >
                <option value="ALLOW">✅ ALLOW</option>
                <option value="DENY">⛔ DENY</option>
              </select>

              <select
                value={addRoleId}
                onChange={(e) => {
                  const val = e.target.value;
                  setAddRoleId(val);
                  if (val === '__custom__' && customMaskDraft === 0) {
                    setCustomMaskDraft(computeRoleMask(roles[0], addDepth));
                  }
                }}
              >
                {roles.map((r) => (
                  <option key={r.roleId} value={r.roleId}>
                    {r.symbol} {r.label}
                  </option>
                ))}
                <option value="__custom__">🎛️ Aangepast bitmask...</option>
              </select>

              <select
                value={addDepth}
                onChange={(e) => setAddDepth(parseInt(e.target.value, 10))}
                title="FileNet InheritableDepth"
              >
                <option value={-1}>Hele boom (-1)</option>
                <option value={0}>Alleen deze map (0)</option>
                <option value={1}>Map + directe inhoud (1)</option>
              </select>

              <button
                className="btn primary sm"
                onClick={handleAddDirectEntry}
                disabled={addType !== 'SPECIAL' && !newGrantee.trim()}
              >
                + Toevoegen
              </button>
            </div>

            {addRoleId === '__custom__' && (
              <div className="group-card" style={{ marginBottom: 10 }}>
                <div className="inline-form" style={{ justifyContent: 'space-between', marginBottom: 6 }}>
                  <strong>🎛️ Kies FileNet AccessRight bits voor nieuwe regel</strong>
                  <code>0x{customMaskDraft.toString(16).toUpperCase().padStart(8, '0')}</code>
                </div>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(220px, 1fr))', gap: 4 }}>
                  {fileNetBits.map((b) => {
                    const checked = (customMaskDraft & b.bit) === b.bit;
                    return (
                      <label key={b.code} className="inline-form" style={{ fontSize: 11, cursor: 'pointer' }}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={(e) =>
                            setCustomMaskDraft((prev) =>
                              e.target.checked ? prev | b.bit : prev & ~b.bit
                            )
                          }
                        />
                        <span>
                          <strong>{b.label}</strong> <code className="muted">{b.code}</code>
                        </span>
                      </label>
                    );
                  })}
                </div>
              </div>
            )}
          </>
        )}

        {/* Source filter pills + Ticket/Reason & Save bar */}
        <div
          className="inline-form"
          style={{ justifyContent: 'space-between', marginBottom: 10, gap: 8 }}
        >
          <div className="segmented light">
            <button
              className={sourceFilter === 'ALL' ? 'active' : ''}
              onClick={() => setSourceFilter('ALL')}
            >
              Alle ({directDraft.length + inheritedPerms.length + defaultPerms.length})
            </button>
            <button
              className={sourceFilter === 'DIRECT' ? 'active' : ''}
              onClick={() => setSourceFilter('DIRECT')}
            >
              ● Direct ({directDraft.length})
            </button>
            <button
              className={sourceFilter === 'INHERITED' ? 'active' : ''}
              onClick={() => setSourceFilter('INHERITED')}
            >
              ↓ Geërfd ({inheritedPerms.length})
            </button>
            <button
              className={sourceFilter === 'DEFAULT' ? 'active' : ''}
              onClick={() => setSourceFilter('DEFAULT')}
            >
              ⚙️ Standaard ({defaultPerms.length})
            </button>
          </div>

          {callerCanEdit && (
            <div className="inline-form">
              <input
                type="text"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Optioneel ticket / reden (bv. INC-12345)"
                style={{ width: 230 }}
              />
              <button
                className="btn primary sm"
                disabled={saving || !isDirty}
                onClick={handleSaveToFileNet}
              >
                {saving ? 'Opslaan...' : '💾 Opslaan naar FileNet CPE'}
              </button>
            </div>
          )}
        </div>

        {/* Unified Live FileNet CPE ACL Table */}
        <table className="compact-table">
          <thead>
            <tr>
              <th>Principal (Grantee)</th>
              <th style={{ width: 92 }}>Type</th>
              <th>Rol-sjabloon / Bitmask (hover voor details)</th>
              <th style={{ width: 175 }}>Toepassing (Depth)</th>
              <th style={{ width: 150 }}>Herkomst</th>
              <th style={{ width: 92 }}>Actie</th>
            </tr>
          </thead>
          <tbody>
            {/* Direct rows (editable directly on FileNet CPE) */}
            {(sourceFilter === 'ALL' || sourceFilter === 'DIRECT') &&
              directDraft.map((entry) => {
                const matchedRole = matchRoleForMask(
                  entry.accessMask,
                  entry.inheritableDepth,
                  roles
                );
                const isDeny = entry.accessType === 'DENY';
                const canEditRow = entry.editableByCaller;
                const badgeMask =
                  entry.original && entry.original.accessMask === entry.accessMask
                    ? entry.original.decodedMask
                    : buildClientDecodedMask(entry.accessMask, fileNetBits);
                return (
                  <tr key={entry.key}>
                    <td>
                      <strong>{entry.granteeName}</strong>
                      {entry.isSystemPrincipal && (
                        <span className="source-chip" style={{ marginLeft: 6 }}>
                          Systeem
                        </span>
                      )}
                      {!canEditRow && (
                        <span
                          className="source-chip"
                          style={{ marginLeft: 4 }}
                          title="Valt buiten je afdelings-prefix of is een systeemgroep"
                        >
                          🔒 Alleen-lezen
                        </span>
                      )}
                    </td>
                    <td>
                      {canEditRow ? (
                        <select
                          value={entry.accessType}
                          onChange={(e) =>
                            updateEntry(entry.key, {
                              accessType: e.target.value as 'ALLOW' | 'DENY'
                            })
                          }
                          style={{ fontSize: 11, padding: '2px 4px' }}
                        >
                          <option value="ALLOW">✅ ALLOW</option>
                          <option value="DENY">⛔ DENY</option>
                        </select>
                      ) : isDeny ? (
                        <span className="deny-pill">⛔ DENY</span>
                      ) : (
                        <span className="status-pill active">✅ ALLOW</span>
                      )}
                    </td>
                    <td>
                      <div className="inline-form" style={{ gap: 6 }}>
                        {canEditRow ? (
                          <select
                            value={matchedRole ? matchedRole.roleId : '__custom__'}
                            onChange={(e) => {
                              const rid = e.target.value;
                              if (rid === '__custom__') {
                                setBitEditorTargetKey(entry.key);
                              } else {
                                const r = roles.find((x) => x.roleId === rid);
                                if (r) {
                                  updateEntry(entry.key, {
                                    accessMask: computeRoleMask(r, entry.inheritableDepth)
                                  });
                                }
                              }
                            }}
                            style={{ fontSize: 11, padding: '2px 6px' }}
                          >
                            {roles.map((r) => (
                              <option key={r.roleId} value={r.roleId}>
                                {r.symbol} {r.label}
                              </option>
                            ))}
                            <option value="__custom__">🎛️ Aangepast</option>
                          </select>
                        ) : matchedRole ? (
                          <span
                            className="role-pill"
                            style={{ background: matchedRole.color, fontSize: 10 }}
                          >
                            {matchedRole.symbol} {matchedRole.label}
                          </span>
                        ) : (
                          <span className="source-chip">Aangepast</span>
                        )}
                        <FileNetMaskBadge
                          mask={badgeMask}
                          accessType={entry.accessType}
                          depthLabel={formatDepthLabel(entry.inheritableDepth)}
                          sourceLabel="● Direct op deze map"
                          compact
                        />
                      </div>
                    </td>
                    <td>
                      {canEditRow ? (
                        <select
                          value={entry.inheritableDepth}
                          onChange={(e) => {
                            const nextDepth = parseInt(e.target.value, 10);
                            const nextMask = matchedRole
                              ? computeRoleMask(matchedRole, nextDepth)
                              : entry.accessMask;
                            updateEntry(entry.key, {
                              inheritableDepth: nextDepth,
                              accessMask: nextMask
                            });
                          }}
                          style={{ fontSize: 11, padding: '2px 4px', width: '100%' }}
                        >
                          <option value={-1}>Hele boom (-1)</option>
                          <option value={0}>Alleen deze map (0)</option>
                          <option value={1}>Map + directe inhoud (1)</option>
                        </select>
                      ) : (
                        <span className="muted" style={{ fontSize: 11 }}>
                          {formatDepthLabel(entry.inheritableDepth)}
                        </span>
                      )}
                    </td>
                    <td style={{ fontSize: 11 }}>● Direct op deze map</td>
                    <td>
                      {canEditRow ? (
                        <div className="inline-form" style={{ gap: 4 }}>
                          <button
                            className="btn sm"
                            onClick={() =>
                              setBitEditorTargetKey(
                                bitEditorTargetKey === entry.key ? null : entry.key
                              )
                            }
                            title="Bewerk losse FileNet AccessRight bits"
                          >
                            🎛️
                          </button>
                          <button
                            className="btn danger sm"
                            onClick={() => removeEntry(entry.key)}
                            title="Verwijder directe FileNet-regel"
                          >
                            ✕
                          </button>
                        </div>
                      ) : (
                        <span className="muted">🔒</span>
                      )}
                    </td>
                  </tr>
                );
              })}

            {/* Inherited & Default rows (read-only live from CPE) */}
            {(sourceFilter === 'ALL' || sourceFilter === 'INHERITED') &&
              inheritedPerms.map((p, idx) => (
                <tr key={`inh-${idx}`} style={{ opacity: 0.8 }}>
                  <td>{p.granteeName}</td>
                  <td>
                    {p.accessType.toUpperCase().includes('DENY') ? (
                      <span className="deny-pill">⛔ DENY</span>
                    ) : (
                      <span className="status-pill active">✅ ALLOW</span>
                    )}
                  </td>
                  <td>
                    <div className="inline-form" style={{ gap: 6 }}>
                      {p.matchedRole && (
                        <span
                          className="role-pill"
                          style={{ background: p.matchedRole.color, fontSize: 10 }}
                        >
                          {p.matchedRole.symbol} {p.matchedRole.label}
                        </span>
                      )}
                      <FileNetMaskBadge
                        mask={p.decodedMask}
                        accessType={p.accessType}
                        depthLabel={p.depthLabel}
                        sourceLabel={p.sourceLabel}
                        compact
                      />
                    </div>
                  </td>
                  <td className="muted" style={{ fontSize: 11 }}>
                    {p.depthLabel}
                  </td>
                  <td className="muted" style={{ fontSize: 11 }}>
                    {p.sourceLabel}
                  </td>
                  <td className="muted">—</td>
                </tr>
              ))}

            {(sourceFilter === 'ALL' || sourceFilter === 'DEFAULT') &&
              defaultPerms.map((p, idx) => (
                <tr key={`def-${idx}`} style={{ opacity: 0.72 }}>
                  <td>{p.granteeName}</td>
                  <td>
                    {p.accessType.toUpperCase().includes('DENY') ? (
                      <span className="deny-pill">⛔ DENY</span>
                    ) : (
                      <span className="status-pill active">✅ ALLOW</span>
                    )}
                  </td>
                  <td>
                    <FileNetMaskBadge
                      mask={p.decodedMask}
                      accessType={p.accessType}
                      depthLabel={p.depthLabel}
                      sourceLabel={p.sourceLabel}
                      compact
                    />
                  </td>
                  <td className="muted" style={{ fontSize: 11 }}>
                    {p.depthLabel}
                  </td>
                  <td className="muted" style={{ fontSize: 11 }}>
                    {p.sourceLabel}
                  </td>
                  <td className="muted">—</td>
                </tr>
              ))}
          </tbody>
        </table>

        {/* Interactive FileNet Bitmask Editor for selected row */}
        {editingBitEntry && (
          <div className="group-card" style={{ marginTop: 10, background: '#f8fafc' }}>
            <div className="card-header" style={{ marginBottom: 6 }}>
              <div>
                <strong>
                  🎛️ FileNet AccessMask bewerken voor <code>{editingBitEntry.granteeName}</code>
                </strong>
                <div className="muted" style={{ fontSize: 11 }}>
                  Hex: <code>0x{editingBitEntry.accessMask.toString(16).toUpperCase().padStart(8, '0')}</code> (dec:{' '}
                  {editingBitEntry.accessMask})
                </div>
              </div>
              <button className="btn sm" onClick={() => setBitEditorTargetKey(null)}>
                Sluiten ✕
              </button>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(225px, 1fr))', gap: 5 }}>
              {fileNetBits.map((b) => {
                const checked = (editingBitEntry.accessMask & b.bit) === b.bit;
                return (
                  <label key={b.code} className="inline-form" style={{ fontSize: 11, cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={(e) => {
                        const nextMask = e.target.checked
                          ? editingBitEntry.accessMask | b.bit
                          : editingBitEntry.accessMask & ~b.bit;
                        updateEntry(editingBitEntry.key, { accessMask: nextMask });
                      }}
                    />
                    <span>
                      <strong>{b.label}</strong> <code className="muted">{b.code}</code>
                    </span>
                  </label>
                );
              })}
            </div>
          </div>
        )}
      </div>

      {/* LAYER 2: Clean Gateway Policy & Restrictions Card (decoupled from FileNet ACLs!) */}
      <div className="card">
        <div className="card-header">
          <div>
            <div className="inline-form">
              <h3 className="card-title">🛡️ Gateway-beleid &amp; Beperkingen op {selectedPath}</h3>
              <span className="layer-badge gateway">Laag 2 · Bovenop FileNet</span>
              {policy?.restricted && <span className="status-pill unmapped">🔒 Beleid actief</span>}
            </div>
            <div className="muted">
              Extra WebDAV/REST-regels die FileNet ACL&apos;s aanvullen (zoals <code>@archief</code>,{' '}
              <code>@structuur</code>, DLP download-blokkade, max grootte en extensies).
            </div>
          </div>
          <div className="inline-form">
            <button
              className="btn sm"
              onClick={() => {
                setPolAllowFiles(true);
                setPolAllowSubfolders(true);
                setPolBlockDownload(false);
                setPolMaxMb(0);
                setPolExtCsv('');
                setPolReason('');
              }}
            >
              🟢 Vrij
            </button>
            <button
              className="btn sm"
              onClick={() => {
                setPolAllowFiles(false);
                setPolAllowSubfolders(false);
                setPolReason('Alleen-lezen archief (@archief)');
              }}
            >
              📦 @archief
            </button>
            <button
              className="btn sm"
              onClick={() => {
                setPolAllowFiles(true);
                setPolAllowSubfolders(false);
                setPolExtCsv('.pdf');
                setPolReason('Alleen PDF-bestanden toegestaan');
              }}
            >
              📄 Alleen PDF
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
          <label className="inline-form" style={{ cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={polAllowFiles}
              onChange={(e) => setPolAllowFiles(e.target.checked)}
            />
            <span>📄 Bestanden uploaden toegestaan</span>
          </label>
          <label className="inline-form" style={{ cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={polAllowSubfolders}
              onChange={(e) => setPolAllowSubfolders(e.target.checked)}
            />
            <span>📁 Submappen aanmaken toegestaan</span>
          </label>
          <label className="inline-form" style={{ cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={polBlockDownload}
              onChange={(e) => setPolBlockDownload(e.target.checked)}
            />
            <span>⛔ DLP: Downloaden/exporteren blokkeren</span>
          </label>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: '1fr 140px 1fr', gap: 8, marginTop: 10 }}>
          <label>
            <div className="muted">Toegestane extensies (leeg = alles)</div>
            <input
              type="text"
              value={polExtCsv}
              onChange={(e) => setPolExtCsv(e.target.value)}
              placeholder=".pdf, .docx, .xlsx"
              style={{ width: '100%' }}
            />
          </label>
          <label>
            <div className="muted">Max grootte (MB)</div>
            <input
              type="number"
              min={0}
              value={polMaxMb}
              onChange={(e) => setPolMaxMb(Math.max(0, parseInt(e.target.value || '0', 10)))}
              style={{ width: '100%' }}
            />
          </label>
          <label>
            <div className="muted">Toelichting / blokkadereden (zichtbaar in _INFO_.txt)</div>
            <input
              type="text"
              value={polReason}
              onChange={(e) => setPolReason(e.target.value)}
              placeholder="bv. Definitief archief — geen wijzigingen"
              style={{ width: '100%' }}
            />
          </label>
        </div>

        <div className="inline-form" style={{ marginTop: 10, justifyContent: 'flex-end' }}>
          <button className="btn primary sm" disabled={polSaving} onClick={handleSavePolicy}>
            {polSaving ? 'Opslaan...' : '💾 Gateway-beleid opslaan'}
          </button>
        </div>
      </div>
    </>
  );
}

function formatDepthLabel(depth: number): string {
  if (depth === 0) return 'Alleen dit object (0)';
  if (depth === 1) return 'Dit object + directe inhoud (1)';
  if (depth === -1) return 'Hele onderliggende boom (-1)';
  return `Diepte ${depth}`;
}

function buildClientDecodedMask(rawMask: number, bits: DecodedFileNetBit[]) {
  const granted = bits.filter((b) => (rawMask & b.bit) === b.bit);
  const missingKey = bits.filter((b) => b.keyRight && (rawMask & b.bit) !== b.bit);
  const has = (code: string) => granted.some((b) => b.code === code);
  return {
    rawMask,
    hex: '0x' + rawMask.toString(16).toUpperCase().padStart(5, '0'),
    hexFull: '0x' + rawMask.toString(16).toUpperCase().padStart(8, '0'),
    forFolder: true,
    matchedLevelLabel: rawMask === 0 ? 'Geen rechten' : `Maatwerk (${granted.length} rechten)`,
    matchedLevelCode: 'CUSTOM',
    grantedCount: granted.length,
    summaryBars: {
      view: (has('READ') ? 'full' : 'none') as 'full' | 'none',
      content: (has('VIEW_CONTENT') ? 'full' : 'na') as 'full' | 'na',
      edit: (has('WRITE')
        ? 'full'
        : has('MINOR_VERSION') || has('MAJOR_VERSION')
        ? 'partial'
        : 'none') as 'full' | 'partial' | 'none',
      structure: (has('LINK') && has('UNLINK') && has('CREATE_CHILD') && has('DELETE')
        ? 'full'
        : has('LINK') || has('UNLINK') || has('CREATE_CHILD') || has('DELETE')
        ? 'partial'
        : 'none') as 'full' | 'partial' | 'none',
      admin: (has('READ_ACL') && has('WRITE_ACL')
        ? 'full'
        : has('READ_ACL') || has('WRITE_ACL') || has('MODIFY_RETENTION')
        ? 'partial'
        : 'none') as 'full' | 'partial' | 'none'
    },
    grantedRights: granted,
    missingKeyRights: missingKey
  };
}
