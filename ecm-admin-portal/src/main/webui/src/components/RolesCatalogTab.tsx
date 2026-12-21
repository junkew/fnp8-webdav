import React, { useState } from 'react';
import type {
  CapabilityGroupDef,
  CapabilityScope,
  RoleDefinition
} from '../types';
import { AsyncDirectoryPicker } from './AsyncDirectoryPicker';
import { FileNetMaskBadge } from './FileNetMaskBadge';

interface Props {
  roles: RoleDefinition[];
  capabilityGroups: CapabilityGroupDef[];
  scopeRootPath: string;
  scopePrefixes?: string[];
  editingRole: RoleDefinition | null;
  onSelectRole: (role: RoleDefinition) => void;
  onChangeEditingRole: (role: RoleDefinition) => void;
  onSaveRole: () => Promise<void>;
  onResetRoles: () => Promise<void>;
  onCreateBlankRole: () => void;
}

export function RolesCatalogTab({
  roles,
  capabilityGroups,
  scopeRootPath,
  scopePrefixes,
  editingRole,
  onSelectRole,
  onChangeEditingRole,
  onSaveRole,
  onResetRoles,
  onCreateBlankRole
}: Props) {
  const [groupToAdd, setGroupToAdd] = useState('');
  const [showGatewayPolicies, setShowGatewayPolicies] = useState(false);

  function updateCapability(capId: string, scope: CapabilityScope) {
    if (!editingRole) return;
    const next = { ...editingRole.capabilities };
    if (scope === 'NONE') {
      delete next[capId];
    } else {
      next[capId] = scope;
    }
    onChangeEditingRole({ ...editingRole, capabilities: next });
  }

  function addBoundGroup() {
    if (!editingRole || !groupToAdd.trim()) return;
    const current = editingRole.boundGroups || [];
    if (!current.includes(groupToAdd.trim())) {
      onChangeEditingRole({
        ...editingRole,
        boundGroups: [...current, groupToAdd.trim()]
      });
    }
    setGroupToAdd('');
  }

  function removeBoundGroup(groupName: string) {
    if (!editingRole) return;
    onChangeEditingRole({
      ...editingRole,
      boundGroups: (editingRole.boundGroups || []).filter((g) => g !== groupName)
    });
  }

  return (
    <div className="single-layout">
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">🎭 Configureerbare Rollen-catalogus</h2>
            <div className="muted">
              Hernoem rollen, pas symbool/kleur aan, koppel ISVD-groepen of verplaats acties zonder code-release.
            </div>
          </div>
          <div className="inline-form">
            <button className="btn" onClick={onCreateBlankRole}>
              + Nieuwe rol
            </button>
            <button className="btn danger" onClick={onResetRoles}>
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
              onClick={() => onSelectRole(r)}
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
              <div style={{ marginTop: 6, display: 'flex', flexDirection: 'column', gap: 4 }}>
                <FileNetMaskBadge mask={r.decodedFolderMask} prefixLabel="📁" compact />
                <FileNetMaskBadge mask={r.decodedDocumentMask} prefixLabel="📄" compact />
              </div>
              {r.boundGroups && r.boundGroups.length > 0 && (
                <div style={{ marginTop: 5, display: 'flex', flexWrap: 'wrap', gap: 3 }}>
                  {r.boundGroups.map((g) => (
                    <span key={g} className="source-chip">
                      👥 {g}
                    </span>
                  ))}
                </div>
              )}
            </div>
          ))}
        </div>

        {editingRole && (
          <div style={{ borderTop: '1px solid var(--border)', paddingTop: 14 }}>
            <div className="card-header">
              <div>
                <h3 className="card-title">
                  Bewerk rol: <code>{editingRole.roleId}</code>
                </h3>
                <div className="inline-form" style={{ marginTop: 6 }}>
                  <FileNetMaskBadge mask={editingRole.decodedFolderMask} prefixLabel="📁 Folder" />
                  <FileNetMaskBadge mask={editingRole.decodedDocumentMask} prefixLabel="📄 Document" />
                </div>
              </div>
              <button className="btn primary" onClick={onSaveRole}>
                💾 Rol opslaan
              </button>
            </div>

            <div className="inline-form" style={{ marginBottom: 12 }}>
              <label>
                Naam:{' '}
                <input
                  type="text"
                  value={editingRole.label}
                  onChange={(e) => onChangeEditingRole({ ...editingRole, label: e.target.value })}
                />
              </label>
              <label>
                Code:{' '}
                <input
                  type="text"
                  value={editingRole.shortCode}
                  style={{ width: 90 }}
                  onChange={(e) =>
                    onChangeEditingRole({ ...editingRole, shortCode: e.target.value })
                  }
                />
              </label>
              <label>
                Symbool:{' '}
                <input
                  type="text"
                  value={editingRole.symbol}
                  style={{ width: 60 }}
                  onChange={(e) => onChangeEditingRole({ ...editingRole, symbol: e.target.value })}
                />
              </label>
              <label>
                Kleur:{' '}
                <input
                  type="color"
                  value={editingRole.color}
                  onChange={(e) => onChangeEditingRole({ ...editingRole, color: e.target.value })}
                />
              </label>
              <label style={{ flex: 1, minWidth: 260 }}>
                Omschrijving:{' '}
                <input
                  type="text"
                  value={editingRole.description}
                  style={{ width: '80%' }}
                  onChange={(e) =>
                    onChangeEditingRole({ ...editingRole, description: e.target.value })
                  }
                />
              </label>
            </div>

            <div
              style={{
                background: 'var(--surface-muted)',
                padding: 10,
                borderRadius: 8,
                marginBottom: 12
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: 8,
                  marginBottom: 8
                }}
              >
                <strong>👥 Gekoppelde ISVD / AD / Keycloak groepen</strong>
                <label className="inline-form">
                  <span className="muted">⬇️ Max. downloads/min (DLP):</span>
                  <input
                    type="number"
                    min={0}
                    max={10000}
                    value={editingRole.contentDownloadRateLimitPerMin ?? 0}
                    style={{
                      width: 85,
                      padding: '4px 8px',
                      border: '1px solid var(--border)',
                      borderRadius: 6
                    }}
                    onChange={(e) =>
                      onChangeEditingRole({
                        ...editingRole,
                        contentDownloadRateLimitPerMin: Math.max(
                          0,
                          parseInt(e.target.value || '0', 10) || 0
                        )
                      })
                    }
                  />
                </label>
              </div>

              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginBottom: 8 }}>
                {(editingRole.boundGroups || []).map((g) => (
                  <span key={g} className="path-chip" style={{ cursor: 'default' }}>
                    <span>👥 {g}</span>
                    <button
                      type="button"
                      className="tree-toggle"
                      style={{ color: '#dc2626', fontWeight: 700 }}
                      onClick={() => removeBoundGroup(g)}
                      title="Koppeling verwijderen"
                    >
                      ✕
                    </button>
                  </span>
                ))}
                {(editingRole.boundGroups || []).length === 0 && (
                  <span className="muted">Nog geen groepen aan deze rol gekoppeld.</span>
                )}
              </div>

              <div className="inline-form">
                <AsyncDirectoryPicker
                  mode="GROUP"
                  value={groupToAdd}
                  onChange={setGroupToAdd}
                  rootPath={scopeRootPath}
                  prefixes={scopePrefixes}
                  excludeValues={editingRole.boundGroups || []}
                  placeholder="Zoek AD/ISVD groep om te koppelen (2+ tekens)..."
                  style={{ minWidth: 320 }}
                />
                <button
                  type="button"
                  className="btn sm"
                  onClick={addBoundGroup}
                  disabled={!groupToAdd.trim()}
                >
                  + Groep koppelen
                </button>
              </div>
            </div>

            <div className="card-header" style={{ marginBottom: 8 }}>
              <div>
                <strong>
                  {showGatewayPolicies
                    ? 'Alle 23 acties (12 FileNet CPE + 11 Gateway-policies)'
                    : '🏛️ 12 directe FileNet CPE rechten (bron van waarheid)'}
                </strong>
                <div className="muted">
                  Hover over een FileNet-bitmask om te zien welke CPE-rechten exact actief worden.
                </div>
              </div>
              <label className="inline-form" style={{ cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={showGatewayPolicies}
                  onChange={(e) => setShowGatewayPolicies(e.target.checked)}
                />
                <span>⚡ Toon ook aanvullende Gateway-policies</span>
              </label>
            </div>

            <table className="compact-table">
              <thead>
                <tr>
                  <th>Laag</th>
                  <th>Actie</th>
                  <th>FileNet AccessRight(s)</th>
                  <th>Toekenning voor deze rol</th>
                </tr>
              </thead>
              <tbody>
                {capabilityGroups.flatMap((g) =>
                  g.capabilities
                    .filter((c) => showGatewayPolicies || c.fileNetNative !== false)
                    .map((c) => {
                      const current = editingRole.capabilities[c.id] || 'NONE';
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
                            <strong>{c.label}</strong>{' '}
                            <span className="muted" style={{ fontSize: 11 }}>
                              ({g.icon} {g.label})
                            </span>
                            <div className="muted">{c.description}</div>
                          </td>
                          <td>
                            {c.fileNetAccessMask > 0 && c.decodedMask ? (
                              <FileNetMaskBadge mask={c.decodedMask} compact />
                            ) : (
                              <span className="muted">{c.fileNetRightsSummary || '0x0'}</span>
                            )}
                          </td>
                          <td>
                            <select
                              value={current}
                              onChange={(e) =>
                                updateCapability(c.id, e.target.value as CapabilityScope)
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
  );
}
