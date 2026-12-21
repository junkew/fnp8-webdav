import React, { useEffect, useState } from 'react';
import { api } from '../api';
import type { AclAuditResponse, CopyAclResponse, ReplaceGroupResponse } from '../types';
import { AsyncDirectoryPicker } from './AsyncDirectoryPicker';

type GovTab = 'copy' | 'replace' | 'audit';

interface Props {
  selectedPath: string;
  subtreeRoot: string;
  scopePrefixes?: string[];
  nativeSyncSupported: boolean;
  onCompleted: (message: string) => Promise<void>;
  onOpenFolder: (path: string) => void;
  onClose: () => void;
}

export function GovernanceModal({
  selectedPath,
  subtreeRoot,
  scopePrefixes,
  nativeSyncSupported,
  onCompleted,
  onOpenFolder,
  onClose
}: Props) {
  const [tab, setTab] = useState<GovTab>('copy');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Copy ACL state
  const [sourcePath, setSourcePath] = useState(selectedPath);
  const [targetPath, setTargetPath] = useState('');
  const [copyInheritance, setCopyInheritance] = useState(true);
  const [mergeCopy, setMergeCopy] = useState(false);
  const [syncNativeCopy, setSyncNativeCopy] = useState(false);
  const [copyPreview, setCopyPreview] = useState<CopyAclResponse | null>(null);

  // Replace Group state
  const [replaceRoot, setReplaceRoot] = useState(subtreeRoot || '/');
  const [fromGroup, setFromGroup] = useState('');
  const [toGroup, setToGroup] = useState('');
  const [syncNativeReplace, setSyncNativeReplace] = useState(false);
  const [replacePreview, setReplacePreview] = useState<ReplaceGroupResponse | null>(null);

  // Audit state
  const [auditRoot, setAuditRoot] = useState(subtreeRoot || '/');
  const [auditData, setAuditData] = useState<AclAuditResponse | null>(null);

  async function runAudit(pathToAudit = auditRoot) {
    try {
      setError(null);
      setBusy(true);
      const res = await api.getAclAudit(pathToAudit || '/');
      setAuditData(res);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (tab === 'audit' && !auditData) {
      runAudit();
    }
  }, [tab]);

  async function runCopy(dryRun: boolean) {
    if (!sourcePath.trim() || !targetPath.trim()) {
      setError('Vul zowel bronmap als doelmap in.');
      return;
    }
    try {
      setError(null);
      setBusy(true);
      const res = await api.copyAcl({
        sourcePath: sourcePath.trim(),
        targetPath: targetPath.trim(),
        copyInheritance,
        merge: mergeCopy,
        dryRun,
        syncNative: !dryRun && syncNativeCopy
      });
      setCopyPreview(res);
      if (!dryRun) {
        await onCompleted(
          `Rechten gekopieerd van '${res.sourcePath}' naar '${res.targetPath}' (${res.newAssignmentCount} lokale regels).`
        );
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function runReplace(dryRun: boolean) {
    if (!fromGroup.trim() || !toGroup.trim()) {
      setError('Kies zowel de oude als de nieuwe AD/ISVD-groep.');
      return;
    }
    try {
      setError(null);
      setBusy(true);
      const res = await api.replaceGroupInSubtree({
        rootPath: replaceRoot.trim() || '/',
        fromGroup: fromGroup.trim(),
        toGroup: toGroup.trim(),
        dryRun,
        syncNative: !dryRun && syncNativeReplace
      });
      setReplacePreview(res);
      if (!dryRun) {
        await onCompleted(
          `Groep '${res.fromGroup}' vervangen door '${res.toGroup}' op ${res.affectedNodes} map(pen) binnen '${res.rootPath}'.`
        );
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  function downloadAuditJson() {
    if (!auditData) return;
    const blob = new Blob([JSON.stringify(auditData, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'ecm-acl-audit.json';
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box" onClick={(e) => e.stopPropagation()}>
        <div className="card-header">
          <div>
            <h2 className="card-title">🛠️ Enterprise Rechten-Governance &amp; Bulk-beheer</h2>
            <div className="muted">
              Rechten kopiëren, reorganisatie-vervanging met dry-run preview, en subtree rechten-audit.
            </div>
          </div>
          <button className="btn sm" onClick={onClose}>
            ✕
          </button>
        </div>

        <div className="segmented light" style={{ marginBottom: 12 }}>
          <button className={tab === 'copy' ? 'active' : ''} onClick={() => setTab('copy')}>
            📋 Kopieer rechten
          </button>
          <button className={tab === 'replace' ? 'active' : ''} onClick={() => setTab('replace')}>
            🔄 Vervang groep in subtree
          </button>
          <button className={tab === 'audit' ? 'active' : ''} onClick={() => setTab('audit')}>
            📊 Subtree Audit &amp; Export
          </button>
        </div>

        {error && <div className="banner error">⚠️ {error}</div>}

        {tab === 'copy' && (
          <div className="group-card">
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 8 }}>
              <label>
                <div className="muted">Bronmap (rechten overnemen van)</div>
                <input
                  type="text"
                  value={sourcePath}
                  onChange={(e) => setSourcePath(e.target.value)}
                  style={{ width: '100%' }}
                />
              </label>
              <label>
                <div className="muted">Doelmap (rechten toepassen op)</div>
                <input
                  type="text"
                  value={targetPath}
                  onChange={(e) => setTargetPath(e.target.value)}
                  placeholder="/Demo-Slimme-Mappen/..."
                  style={{ width: '100%' }}
                />
              </label>
            </div>
            <div className="inline-form" style={{ marginBottom: 10 }}>
              <label className="inline-form">
                <input
                  type="checkbox"
                  checked={copyInheritance}
                  onChange={(e) => setCopyInheritance(e.target.checked)}
                />
                <span>Overervingsinstelling meenemen</span>
              </label>
              <label className="inline-form">
                <input
                  type="checkbox"
                  checked={mergeCopy}
                  onChange={(e) => setMergeCopy(e.target.checked)}
                />
                <span>Samenvoegen (bestaande doel-ACLs behouden)</span>
              </label>
              {nativeSyncSupported && (
                <label className="inline-form">
                  <input
                    type="checkbox"
                    checked={syncNativeCopy}
                    onChange={(e) => setSyncNativeCopy(e.target.checked)}
                  />
                  <span>Direct syncen naar FileNet CPE</span>
                </label>
              )}
            </div>
            <div className="inline-form">
              <button className="btn" disabled={busy} onClick={() => runCopy(true)}>
                👁️ Dry-run preview
              </button>
              <button className="btn primary" disabled={busy} onClick={() => runCopy(false)}>
                📋 Uitvoeren
              </button>
            </div>

            {copyPreview && (
              <div style={{ marginTop: 10, paddingTop: 10, borderTop: '1px solid var(--border)' }}>
                <strong>
                  {copyPreview.dryRun ? '👁️ Preview (nog niet opgeslagen)' : '✅ Uitgevoerd'}:
                </strong>{' '}
                <code>{copyPreview.sourcePath}</code> → <code>{copyPreview.targetPath}</code> (
                {copyPreview.previousAssignmentCount} → <strong>{copyPreview.newAssignmentCount}</strong>{' '}
                lokale toewijzingen)
              </div>
            )}
          </div>
        )}

        {tab === 'replace' && (
          <div className="group-card">
            <div style={{ marginBottom: 8 }}>
              <label>
                <div className="muted">Subtree Root (waar binnen vervangen wordt)</div>
                <input
                  type="text"
                  value={replaceRoot}
                  onChange={(e) => setReplaceRoot(e.target.value)}
                  style={{ width: '100%' }}
                />
              </label>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 10 }}>
              <div>
                <div className="muted" style={{ marginBottom: 3 }}>
                  Oude AD/ISVD-groep (vervangen)
                </div>
                <AsyncDirectoryPicker
                  mode="GROUP"
                  value={fromGroup}
                  onChange={setFromGroup}
                  rootPath={replaceRoot || '/'}
                  prefixes={scopePrefixes}
                  placeholder="Kies oude groep..."
                />
              </div>
              <div>
                <div className="muted" style={{ marginBottom: 3 }}>
                  Nieuwe AD/ISVD-groep (doel)
                </div>
                <AsyncDirectoryPicker
                  mode="GROUP"
                  value={toGroup}
                  onChange={setToGroup}
                  rootPath={replaceRoot || '/'}
                  prefixes={scopePrefixes}
                  placeholder="Kies nieuwe groep..."
                />
              </div>
            </div>
            <div className="inline-form" style={{ marginBottom: 10 }}>
              {nativeSyncSupported && (
                <label className="inline-form">
                  <input
                    type="checkbox"
                    checked={syncNativeReplace}
                    onChange={(e) => setSyncNativeReplace(e.target.checked)}
                  />
                  <span>Alle geraakte mappen direct syncen naar FileNet CPE</span>
                </label>
              )}
            </div>
            <div className="inline-form">
              <button className="btn" disabled={busy} onClick={() => runReplace(true)}>
                👁️ Dry-run preview (bekijk geraakte mappen)
              </button>
              <button
                className="btn primary"
                disabled={busy || !replacePreview || replacePreview.affectedNodes === 0}
                onClick={() => runReplace(false)}
                title="Voer eerst een Dry-run preview uit om de impact te zien"
              >
                🔄 Vervanging definitief uitvoeren
              </button>
            </div>

            {replacePreview && (
              <div style={{ marginTop: 10, paddingTop: 10, borderTop: '1px solid var(--border)' }}>
                <strong>
                  {replacePreview.dryRun ? '👁️ Dry-run resultaat' : '✅ Vervanging uitgevoerd'}:
                </strong>{' '}
                <strong>{replacePreview.affectedNodes}</strong> map(pen),{' '}
                <strong>{replacePreview.replacedEntries}</strong> toewijzing(en) van{' '}
                <code>{replacePreview.fromGroup}</code> → <code>{replacePreview.toGroup}</code>.
                {replacePreview.nodes.length > 0 && (
                  <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
                    {replacePreview.nodes.map((n) => (
                      <li key={n.path}>
                        <code>{n.path}</code> ({n.replacedCount} regel(s))
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
        )}

        {tab === 'audit' && (
          <div>
            <div className="inline-form" style={{ marginBottom: 10 }}>
              <input
                type="text"
                value={auditRoot}
                onChange={(e) => setAuditRoot(e.target.value)}
                placeholder="/"
                style={{ flex: 1 }}
              />
              <button className="btn" disabled={busy} onClick={() => runAudit(auditRoot)}>
                ↻ Scan subtree
              </button>
              <a
                className="btn primary"
                href={api.getAclAuditCsvUrl(auditRoot || '/')}
                style={{ textDecoration: 'none' }}
              >
                ⬇️ Export CSV
              </a>
              <button className="btn" disabled={!auditData} onClick={downloadAuditJson}>
                ⬇️ Export JSON
              </button>
            </div>

            {auditData && (
              <>
                <div className="kpi-grid" style={{ marginBottom: 10 }}>
                  <div className="kpi-card">
                    <div className="kpi-value">{auditData.totalNodesWithCustomAcl}</div>
                    <div className="kpi-label">Mappen met afwijkende rechten</div>
                  </div>
                  <div className="kpi-card">
                    <div className="kpi-value" style={{ color: '#d97706' }}>
                      {auditData.brokenInheritanceCount}
                    </div>
                    <div className="kpi-label">✂️ Doorbroken overerving</div>
                  </div>
                  <div className="kpi-card">
                    <div className="kpi-value" style={{ color: '#2563eb' }}>
                      {auditData.nativeSourceOfTruth
                        ? auditData.scannedFolderCount ?? auditData.nodes.length
                        : auditData.totalLocalAssignments ?? 0}
                    </div>
                    <div className="kpi-label">
                      {auditData.nativeSourceOfTruth
                        ? '🏛️ FileNet mappen gescand'
                        : 'Lokale ACL-toewijzingen'}
                    </div>
                  </div>
                </div>
                <table className="compact-table">
                  <thead>
                    <tr>
                      <th>Mappad</th>
                      <th>Overerving</th>
                      <th>Directe rechten</th>
                      <th>{auditData.nativeSourceOfTruth ? 'Owner' : 'Gewijzigd door'}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditData.nodes
                      .filter((n) => !auditData.nativeSourceOfTruth || n.hasCustomAcl)
                      .map((n) => {
                        const inherits = auditData.nativeSourceOfTruth
                          ? n.inheritParentPermissions !== false
                          : n.inheritFromParent !== false;
                        return (
                          <tr key={n.path}>
                            <td>
                              <button
                                className="path-chip"
                                onClick={() => {
                                  onOpenFolder(n.path);
                                  onClose();
                                }}
                              >
                                📁 {n.path}
                              </button>
                            </td>
                            <td>{inherits ? '🔗 Erft + extra' : '✂️ Doorbroken'}</td>
                            <td>
                              {auditData.nativeSourceOfTruth
                                ? (n.directGrantees || []).map((g, i) => (
                                    <span key={i} className="source-chip ldap">
                                      🏛️ {g}
                                    </span>
                                  ))
                                : (n.localAssignments || []).map((a, i) => (
                                    <span key={i} className="source-chip">
                                      {a.granteeType === 'GROUP' ? '👥' : '👤'} {a.grantee} ({a.roleId})
                                    </span>
                                  ))}
                            </td>
                            <td className="muted">
                              {auditData.nativeSourceOfTruth ? n.owner || '—' : n.updatedBy || '—'}
                            </td>
                          </tr>
                        );
                      })}
                    {auditData.nodes.length === 0 && (
                      <tr>
                        <td colSpan={4} className="muted">
                          Geen afwijkende rechten of doorbroken overerving gevonden onder{' '}
                          <code>{auditData.rootPath}</code>.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
