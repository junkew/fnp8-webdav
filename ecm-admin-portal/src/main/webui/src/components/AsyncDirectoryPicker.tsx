import React, { useEffect, useRef, useState } from 'react';
import { api } from '../api';

export interface PickerItem {
  value: string;
  label: string;
  sublabel?: string;
  badge?: string;
  inDirectory?: boolean;
}

interface Props {
  mode: 'GROUP' | 'USER';
  value: string;
  onChange: (val: string) => void;
  placeholder?: string;
  rootPath?: string;
  prefixes?: string[];
  suggestedItems?: PickerItem[];
  excludeValues?: string[];
  style?: React.CSSProperties;
}

const RECENT_KEY_PREFIX = 'ecm_portal_recent_';

function loadRecent(mode: 'GROUP' | 'USER'): string[] {
  try {
    const raw = sessionStorage.getItem(RECENT_KEY_PREFIX + mode);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === 'string').slice(0, 6) : [];
  } catch {
    return [];
  }
}

function saveRecent(mode: 'GROUP' | 'USER', val: string) {
  if (!val.trim()) return;
  try {
    const next = [val.trim(), ...loadRecent(mode).filter((x) => x.toLowerCase() !== val.trim().toLowerCase())].slice(0, 6);
    sessionStorage.setItem(RECENT_KEY_PREFIX + mode, JSON.stringify(next));
  } catch {
    // ignore storage errors
  }
}

/**
 * Scalable Enterprise Async Combobox for 1,000–2,000+ AD/ISVD groups and 20,000+ users.
 * Queries server-side with 220 ms debounce (max 25 results per search) while surfacing
 * subtree-used and recently picked items immediately on focus.
 */
export function AsyncDirectoryPicker({
  mode,
  value,
  onChange,
  placeholder,
  rootPath = '/',
  prefixes,
  suggestedItems = [],
  excludeValues = [],
  style
}: Props) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState(value);
  const [loading, setLoading] = useState(false);
  const [remoteItems, setRemoteItems] = useState<PickerItem[]>([]);
  const [recent, setRecent] = useState<string[]>(() => loadRecent(mode));
  const containerRef = useRef<HTMLDivElement>(null);
  const fetchSeq = useRef(0);

  useEffect(() => {
    setQuery(value);
  }, [value]);

  useEffect(() => {
    setRecent(loadRecent(mode));
  }, [mode]);

  useEffect(() => {
    function handleOutside(e: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

  useEffect(() => {
    if (!open) return;
    const seq = ++fetchSeq.current;
    const q = query.trim();
    const timer = window.setTimeout(async () => {
      try {
        setLoading(true);
        if (mode === 'GROUP') {
          const res = await api.getDirectoryGroups({
            q,
            rootPath,
            prefixes,
            limit: 25
          });
          if (seq !== fetchSeq.current) return;
          setRemoteItems(
            res.groups.map((g) => ({
              value: g.shortName,
              label: g.shortName,
              sublabel: g.boundRoles.length > 0
                ? g.boundRoles.map((r) => r.label).join(', ')
                : g.distinguishedName || (g.inDirectory ? 'ISVD / LDAP' : 'Alleen RBAC-config'),
              badge: g.usedInSubtree ? '📌 Subtree' : g.inDirectory ? '🟢 ISVD' : '⚪ Config',
              inDirectory: g.inDirectory
            }))
          );
        } else {
          const res = await api.getDirectoryUsers(q, 25);
          if (seq !== fetchSeq.current) return;
          setRemoteItems(
            res.users.map((u) => ({
              value: u.shortName,
              label: u.displayName && u.displayName !== u.shortName ? `${u.shortName} (${u.displayName})` : u.shortName,
              sublabel: u.email || u.distinguishedName || (u.inDirectory ? 'ISVD / LDAP' : 'Lokaal'),
              badge: u.inDirectory ? '🟢 ISVD' : '⚪ Lokaal',
              inDirectory: u.inDirectory
            }))
          );
        }
      } catch {
        if (seq === fetchSeq.current) setRemoteItems([]);
      } finally {
        if (seq === fetchSeq.current) setLoading(false);
      }
    }, q ? 220 : 10);
    return () => window.clearTimeout(timer);
  }, [open, query, mode, rootPath, prefixes?.join(',')]);

  const excludeSet = new Set(excludeValues.map((x) => x.toLowerCase()));
  const filteredRemote = remoteItems.filter((it) => !excludeSet.has(it.value.toLowerCase()));
  const filteredSuggested = !query.trim()
    ? suggestedItems.filter((it) => !excludeSet.has(it.value.toLowerCase()))
    : [];
  const filteredRecent = !query.trim()
    ? recent.filter(
        (r) =>
          !excludeSet.has(r.toLowerCase()) &&
          !filteredSuggested.some((s) => s.value.toLowerCase() === r.toLowerCase())
      )
    : [];

  function pick(val: string) {
    saveRecent(mode, val);
    setRecent(loadRecent(mode));
    setQuery(val);
    onChange(val);
    setOpen(false);
  }

  return (
    <div ref={containerRef} className="async-picker" style={style}>
      <div className="async-picker-input-wrap">
        <input
          type="text"
          value={query}
          onFocus={() => setOpen(true)}
          onChange={(e) => {
            setQuery(e.target.value);
            onChange(e.target.value);
            setOpen(true);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Escape') setOpen(false);
            if (e.key === 'Enter' && open && filteredRemote.length > 0) {
              e.preventDefault();
              pick(filteredRemote[0].value);
            }
          }}
          placeholder={
            placeholder ||
            (mode === 'GROUP'
              ? 'Zoek AD/ISVD groep (2+ tekens of klik)...'
              : 'Zoek gebruiker op naam/login (2+ tekens)...')
          }
          style={{ width: '100%', paddingRight: 44 }}
        />
        {query && (
          <button
            type="button"
            className="async-picker-clear"
            title="Leegmaken"
            onClick={() => {
              setQuery('');
              onChange('');
              setOpen(true);
            }}
          >
            ✕
          </button>
        )}
        <button
          type="button"
          className="async-picker-toggle"
          title="Open lijst"
          onClick={() => setOpen((o) => !o)}
        >
          {loading ? '⏳' : '▾'}
        </button>
      </div>

      {open && (
        <div className="async-picker-menu">
          {filteredSuggested.length > 0 && (
            <div>
              <div className="picker-section-title">⭐ Al gebruikt in deze subtree</div>
              {filteredSuggested.slice(0, 8).map((item) => (
                <button
                  key={`sug-${item.value}`}
                  type="button"
                  className="picker-option"
                  onClick={() => pick(item.value)}
                >
                  <div>
                    <strong>{item.label}</strong>
                    {item.sublabel && <div className="muted" style={{ fontSize: 11 }}>{item.sublabel}</div>}
                  </div>
                  <span className="picker-badge">{item.badge || '📌 Subtree'}</span>
                </button>
              ))}
            </div>
          )}

          {filteredRecent.length > 0 && (
            <div>
              <div className="picker-section-title">🕒 Recent gekozen</div>
              {filteredRecent.map((val) => (
                <button
                  key={`rec-${val}`}
                  type="button"
                  className="picker-option"
                  onClick={() => pick(val)}
                >
                  <strong>{val}</strong>
                  <span className="picker-badge">Recent</span>
                </button>
              ))}
            </div>
          )}

          <div>
            <div className="picker-section-title">
              {mode === 'GROUP' ? '👥 Live ISVD / LDAP groepen' : '👤 Live ISVD / LDAP gebruikers'}
              {prefixes && prefixes.length > 0 && mode === 'GROUP' && (
                <span> · prefix: {prefixes.join(', ')}</span>
              )}
              {loading && ' · zoeken...'}
            </div>
            {filteredRemote.map((item) => (
              <button
                key={`rem-${item.value}`}
                type="button"
                className="picker-option"
                onClick={() => pick(item.value)}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                    {item.label}
                  </div>
                  {item.sublabel && (
                    <div
                      className="muted"
                      style={{
                        fontSize: 11,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap'
                      }}
                    >
                      {item.sublabel}
                    </div>
                  )}
                </div>
                {item.badge && <span className="picker-badge">{item.badge}</span>}
              </button>
            ))}
            {!loading && filteredRemote.length === 0 && (
              <div className="muted" style={{ padding: '8px 10px' }}>
                Geen directe treffers voor &ldquo;{query.trim()}&rdquo;.
              </div>
            )}
            {query.trim() &&
              !filteredRemote.some((r) => r.value.toLowerCase() === query.trim().toLowerCase()) && (
                <button
                  type="button"
                  className="picker-option"
                  style={{ borderTop: '1px solid var(--border)' }}
                  onClick={() => pick(query.trim())}
                >
                  <span>
                    ✏️ Gebruik handmatige waarde: <strong>{query.trim()}</strong>
                  </span>
                </button>
              )}
          </div>
        </div>
      )}
    </div>
  );
}
