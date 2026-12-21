import React from 'react';
import type { GatewayInfo, UserFavorite, UserSubscription } from '../types';

interface Props {
  info: GatewayInfo | null;
  favorites: UserFavorite[];
  subscriptions: UserSubscription[];
  onRemoveFavorite: (path: string) => void;
  onRemoveSubscription: (path: string) => void;
  onOpenFolder: (path: string) => void;
}

export function UserStateTab({
  info,
  favorites,
  subscriptions,
  onRemoveFavorite,
  onRemoveSubscription,
  onOpenFolder
}: Props) {
  return (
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
              <p className="muted">Geen favorieten. Pin een map op het tabblad Rechten &amp; Mappenboom.</p>
            )}
            {favorites.map((f) => (
              <div
                key={f.nodePath}
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  padding: '5px 0',
                  borderBottom: '1px solid var(--border)'
                }}
              >
                <span
                  style={{ cursor: 'pointer' }}
                  onClick={() => onOpenFolder(f.nodePath)}
                  title="Open deze map in Rechten & Mappenboom"
                >
                  {f.collection ? '📁' : '📄'} <strong>{f.label}</strong>{' '}
                  <code className="muted">{f.nodePath}</code>
                </span>
                <button className="btn danger sm" onClick={() => onRemoveFavorite(f.nodePath)}>
                  ✕
                </button>
              </div>
            ))}
          </div>

          <div className="group-card">
            <h3 className="card-title" style={{ marginBottom: 8 }}>
              🔔 Abonnementen ({subscriptions.length})
            </h3>
            {subscriptions.length === 0 && <p className="muted">Geen abonnementen actief.</p>}
            {subscriptions.map((s) => (
              <div
                key={s.nodePath}
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  padding: '5px 0',
                  borderBottom: '1px solid var(--border)'
                }}
              >
                <span style={{ cursor: 'pointer' }} onClick={() => onOpenFolder(s.nodePath)}>
                  🔔 <code>{s.nodePath}</code>{' '}
                  <span className="muted">({s.eventTypes.join(', ')})</span>
                </span>
                <button className="btn danger sm" onClick={() => onRemoveSubscription(s.nodePath)}>
                  ✕
                </button>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
