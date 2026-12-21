import React, { useState } from 'react';
import type { DepartmentScope } from '../types';

interface Props {
  scopes: DepartmentScope[];
  selectedPath: string;
  canManageScopes?: boolean;
  onSave: (scope: DepartmentScope) => Promise<void>;
  onDelete: (scopeId: string) => Promise<void>;
  onActivate: (scopeId: string) => void;
  onClose: () => void;
}

export function ScopesModal({
  scopes,
  selectedPath,
  canManageScopes = true,
  onSave,
  onDelete,
  onActivate,
  onClose
}: Props) {
  const [scopeId, setScopeId] = useState('');
  const [label, setLabel] = useState('');
  const [rootPath, setRootPath] = useState(selectedPath || '/');
  const [prefixesText, setPrefixesText] = useState('FN_, ECM_');
  const [adminsText, setAdminsText] = useState('p8admins');
  const [description, setDescription] = useState('');
  const [groupsOnly, setGroupsOnly] = useState(false);
  const [busy, setBusy] = useState(false);

  function loadForEdit(s: DepartmentScope) {
    setScopeId(s.scopeId);
    setLabel(s.label);
    setRootPath(s.rootPath);
    setPrefixesText(s.groupPrefixes.join(', '));
    setAdminsText(s.delegatedAdminGroups.join(', '));
    setDescription(s.description);
    setGroupsOnly(Boolean(s.groupsOnly));
  }

  function resetForm() {
    setScopeId('');
    setLabel('');
    setRootPath(selectedPath || '/');
    setPrefixesText('');
    setAdminsText('');
    setDescription('');
    setGroupsOnly(false);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    const effectiveId =
      scopeId.trim() ||
      label
        .trim()
        .toLowerCase()
        .replace(/[^a-z0-9_-]+/g, '_');
    if (!effectiveId) return;
    try {
      setBusy(true);
      await onSave({
        scopeId: effectiveId,
        label: label.trim() || effectiveId,
        rootPath: rootPath.trim() || '/',
        groupPrefixes: prefixesText
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean),
        delegatedAdminGroups: adminsText
          .split(',')
          .map((x) => x.trim())
          .filter(Boolean),
        description: description.trim(),
        groupsOnly
      });
      resetForm();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-box" onClick={(e) => e.stopPropagation()}>
        <div className="card-header">
          <div>
            <h2 className="card-title">🏢 Afdelings-scopes (Gedelegeerd Subtree-beheer)</h2>
            <div className="muted">
              Beperk bij 1.000–2.000 AD-groepen de mappenboom, groepspicker en overzichten tot één
              afdelings-subtree en naamconventie-prefix.
            </div>
          </div>
          <button className="btn sm" onClick={onClose}>
            ✕
          </button>
        </div>

        <table className="compact-table" style={{ marginBottom: 14 }}>
          <thead>
            <tr>
              <th>Afdeling / Scope</th>
              <th>Subtree Root</th>
              <th>Groep-prefixes</th>
              <th>Gedelegeerde beheerders</th>
              <th style={{ width: 170 }}>Actie</th>
            </tr>
          </thead>
          <tbody>
            {scopes.map((s) => (
              <tr key={s.scopeId}>
                <td>
                  <strong>{s.label}</strong>{' '}
                  {s.groupsOnly && (
                    <span className="source-chip" title="Alleen AD-groepen toegestaan voor afdelingsbeheerders">
                      👥 Alleen groepen
                    </span>
                  )}
                  <div className="muted">
                    <code>{s.scopeId}</code>
                    {s.description ? ` · ${s.description}` : ''}
                  </div>
                </td>
                <td>
                  <code>{s.rootPath}</code>
                </td>
                <td>
                  {s.groupPrefixes.length > 0 ? (
                    s.groupPrefixes.map((p) => (
                      <span key={p} className="source-chip ldap">
                        {p}*
                      </span>
                    ))
                  ) : (
                    <span className="muted">Alle</span>
                  )}
                </td>
                <td className="muted">{s.delegatedAdminGroups.join(', ') || '—'}</td>
                <td>
                  <div className="inline-form">
                    <button
                      className="btn primary sm"
                      onClick={() => {
                        onActivate(s.scopeId);
                        onClose();
                      }}
                    >
                      Activeren
                    </button>
                    {canManageScopes && (
                      <>
                        <button className="btn sm" onClick={() => loadForEdit(s)}>
                          ✏️
                        </button>
                        <button className="btn danger sm" onClick={() => onDelete(s.scopeId)}>
                          ✕
                        </button>
                      </>
                    )}
                  </div>
                </td>
              </tr>
            ))}
            {scopes.length === 0 && (
              <tr>
                <td colSpan={5} className="muted">
                  Nog geen afdelings-scopes geconfigureerd. Maak er hieronder één aan (bv. voor{' '}
                  <code>{selectedPath}</code>).
                </td>
              </tr>
            )}
          </tbody>
        </table>

        {canManageScopes && (
        <form onSubmit={handleSubmit} className="group-card">
          <div className="card-header" style={{ marginBottom: 8 }}>
            <strong>{scopeId ? `Scope bewerken: ${scopeId}` : '+ Nieuwe afdelings-scope'}</strong>
            <button type="button" className="btn sm" onClick={resetForm}>
              Leegmaken
            </button>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 8 }}>
            <label>
              <div className="muted">Naam afdeling / werkruimte *</div>
              <input
                type="text"
                required
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="bv. Afdeling Financiën"
                style={{ width: '100%' }}
              />
            </label>
            <label>
              <div className="muted">Scope ID (optioneel)</div>
              <input
                type="text"
                value={scopeId}
                onChange={(e) => setScopeId(e.target.value)}
                placeholder="bv. financien"
                style={{ width: '100%' }}
              />
            </label>
            <label>
              <div className="muted">Subtree Root-pad *</div>
              <div className="inline-form">
                <input
                  type="text"
                  required
                  value={rootPath}
                  onChange={(e) => setRootPath(e.target.value)}
                  placeholder="/Afdelingen/Financien"
                  style={{ flex: 1 }}
                />
                <button
                  type="button"
                  className="btn sm"
                  onClick={() => setRootPath(selectedPath || '/')}
                  title="Vul huidig geselecteerde map in"
                >
                  Huidige map
                </button>
              </div>
            </label>
            <label>
              <div className="muted">Toegestane AD/ISVD groep-prefixes (komma-gescheiden)</div>
              <input
                type="text"
                value={prefixesText}
                onChange={(e) => setPrefixesText(e.target.value)}
                placeholder="bv. GG_ECM_FIN_, FN_"
                style={{ width: '100%' }}
              />
            </label>
            <label>
              <div className="muted">Gedelegeerde beheergroepen (komma-gescheiden)</div>
              <input
                type="text"
                value={adminsText}
                onChange={(e) => setAdminsText(e.target.value)}
                placeholder="bv. GG_ECM_FIN_Beheer, p8admins"
                style={{ width: '100%' }}
              />
            </label>
            <label>
              <div className="muted">Omschrijving</div>
              <input
                type="text"
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Korte toelichting"
                style={{ width: '100%' }}
              />
            </label>
          </div>
          <label className="inline-form" style={{ marginBottom: 10, cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={groupsOnly}
              onChange={(e) => setGroupsOnly(e.target.checked)}
            />
            <span>
              👥 <strong>Alleen AD/ISVD-groepen toestaan</strong> voor afdelingsbeheerders binnen
              deze scope (blokkeer losse gebruikers)
            </span>
          </label>
          <button type="submit" className="btn primary" disabled={busy}>
            {busy ? 'Opslaan...' : '💾 Afdelings-scope opslaan'}
          </button>
        </form>
        )}
      </div>
    </div>
  );
}
