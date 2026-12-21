import React, { useEffect, useState } from 'react';
import { api } from '../api';
import type { AclAuditEntry } from '../types';

interface Props {
  defaultPathPrefix?: string;
  onOpenFolder: (path: string) => void;
}

const ACTION_META: Record<string, { label: string; color: string }> = {
  SAVE_NATIVE_ACL: { label: '🏛️ FileNet ACL opgeslagen', color: '#2563eb' },
  BREAK_INHERITANCE: { label: '✂️ Overerving doorbroken', color: '#d97706' },
  RESTORE_INHERITANCE: { label: '🔗 Overerving hersteld', color: '#059669' },
  COPY_ACL: { label: '📋 ACL gekopieerd', color: '#4f46e5' },
  REPLACE_GROUP: { label: '🔄 Groep vervangen', color: '#7c3aed' },
  LINK_SECURITY_FOLDER: { label: '🔗 Documenten gekoppeld', color: '#0284c7' },
  SAVE_POLICY: { label: '🛡️ Gateway-beleid', color: '#0f766e' }
};

export function AuditLogTab({ defaultPathPrefix = '', onOpenFolder }: Props) {
  const [pathPrefix, setPathPrefix] = useState(defaultPathPrefix === '/' ? '' : defaultPathPrefix);
  const [actor, setActor] = useState('');
  const [entries, setEntries] = useState<AclAuditEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  async function load() {
    try {
      setLoading(true);
      setError(null);
      const res = await api.getAclAuditLog({
        pathPrefix,
        actor,
        limit: 150
      });
      setEntries(res.entries);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  return (
    <div className="single-layout">
      <div className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">📜 Compliance Audit Log (Before / After Diff)</h2>
            <div className="muted">
              Elke FileNet CPE rechtenwijziging, overervingsactie, SecurityFolder-koppeling en
              Gateway-beleidswijziging wordt vastgelegd in zowel OTLP/Loki als de State Store.
            </div>
          </div>
          <button className="btn sm" onClick={load} disabled={loading}>
            {loading ? 'Laden...' : '↻ Vernieuwen'}
          </button>
        </div>

        <div className="inline-form" style={{ marginBottom: 12 }}>
          <input
            type="text"
            value={pathPrefix}
            onChange={(e) => setPathPrefix(e.target.value)}
            placeholder="Filter op mappad (bv. /Demo-Slimme-Mappen)"
            style={{ width: 280 }}
          />
          <input
            type="text"
            value={actor}
            onChange={(e) => setActor(e.target.value)}
            placeholder="Filter op beheerder (bv. p8admin)"
            style={{ width: 220 }}
          />
          <button className="btn primary sm" onClick={load} disabled={loading}>
            🔍 Filteren
          </button>
          <span className="muted" style={{ marginLeft: 'auto' }}>
            {entries.length} logregel(s)
          </span>
        </div>

        {error && <div className="banner error">⚠️ {error}</div>}

        <table className="compact-table">
          <thead>
            <tr>
              <th style={{ width: 150 }}>Tijdstip</th>
              <th style={{ width: 140 }}>Beheerder</th>
              <th style={{ width: 190 }}>Actie</th>
              <th>Map</th>
              <th>Ticket / Reden</th>
              <th>Samenvatting</th>
              <th style={{ width: 85 }}>Diff</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((e) => {
              const meta = ACTION_META[e.action] || { label: e.action, color: '#475569' };
              const isExpanded = expandedId === e.auditId;
              return (
                <React.Fragment key={e.auditId}>
                  <tr>
                    <td className="muted" style={{ fontSize: 11, whiteSpace: 'nowrap' }}>
                      {new Date(e.timestamp).toLocaleString('nl-NL')}
                    </td>
                    <td>
                      <strong>{e.actor}</strong>
                      <div className="muted" style={{ fontSize: 10 }}>
                        {e.authMode}
                        {e.scopeId ? ` · scope: ${e.scopeId}` : ''}
                      </div>
                    </td>
                    <td>
                      <span
                        className="role-pill"
                        style={{ background: meta.color, fontSize: 10 }}
                      >
                        {meta.label}
                      </span>
                    </td>
                    <td>
                      <button className="path-chip" onClick={() => onOpenFolder(e.path)}>
                        📁 {e.path}
                      </button>
                    </td>
                    <td>
                      {e.reason ? (
                        <code style={{ fontSize: 11 }}>{e.reason}</code>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td style={{ fontSize: 12 }}>{e.summary}</td>
                    <td>
                      <button
                        className="btn sm"
                        onClick={() => setExpandedId(isExpanded ? null : e.auditId)}
                      >
                        {isExpanded ? 'Verberg' : '🔍 Diff'}
                      </button>
                    </td>
                  </tr>
                  {isExpanded && (
                    <tr>
                      <td colSpan={7} style={{ background: 'var(--surface-muted)' }}>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                          <div className="group-card" style={{ background: '#fff' }}>
                            <strong>⏮️ Voor wijziging (Before)</strong>
                            <pre
                              style={{
                                margin: '6px 0 0',
                                fontSize: 11,
                                maxHeight: 240,
                                overflow: 'auto'
                              }}
                            >
                              {JSON.stringify(e.beforeState, null, 2)}
                            </pre>
                          </div>
                          <div className="group-card" style={{ background: '#fff' }}>
                            <strong>⏭️ Na wijziging (After)</strong>
                            <pre
                              style={{
                                margin: '6px 0 0',
                                fontSize: 11,
                                maxHeight: 240,
                                overflow: 'auto'
                              }}
                            >
                              {JSON.stringify(e.afterState, null, 2)}
                            </pre>
                          </div>
                        </div>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              );
            })}
            {entries.length === 0 && !loading && (
              <tr>
                <td colSpan={7} className="muted">
                  Nog geen rechten- of beleidswijzigingen geregistreerd voor dit filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
