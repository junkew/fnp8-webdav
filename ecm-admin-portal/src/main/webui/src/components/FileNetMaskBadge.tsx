import React, { useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { DecodedFileNetMask } from '../types';

interface Props {
  mask?: DecodedFileNetMask | null;
  prefixLabel?: string;
  depthLabel?: string;
  sourceLabel?: string;
  accessType?: string;
  compact?: boolean;
}

const BAR_META: Array<{
  key: keyof DecodedFileNetMask['summaryBars'];
  label: string;
  short: string;
}> = [
  { key: 'view', label: 'Zien (READ)', short: 'Z' },
  { key: 'content', label: 'Inhoud (VIEW_CONTENT)', short: 'I' },
  { key: 'edit', label: 'Bewerken & Versies', short: 'B' },
  { key: 'structure', label: 'Structuur & Verwijderen', short: 'S' },
  { key: 'admin', label: 'Beveiliging & Compliance', short: 'A' }
];

/**
 * Scan-friendly FileNet P8 AccessMask indicator:
 * - Shows a 5-block visual strength meter (View, Content, Edit, Structure, Admin) + matched
 *   FileNet AccessLevel label + hex mask chip.
 * - On hover/focus, opens a rich human-readable popover rendered in a document.body portal
 *   (position: fixed, z-index: 9999) so it is never clipped by cards, tables, or transforms.
 */
export function FileNetMaskBadge({
  mask,
  prefixLabel,
  depthLabel,
  sourceLabel,
  accessType,
  compact = false
}: Props) {
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ top: number; left: number; ready: boolean }>({
    top: 0,
    left: 0,
    ready: false
  });
  const triggerRef = useRef<HTMLSpanElement | null>(null);
  const popoverRef = useRef<HTMLDivElement | null>(null);

  useLayoutEffect(() => {
    if (!open || !triggerRef.current || !popoverRef.current) {
      return;
    }

    const updatePosition = () => {
      if (!triggerRef.current || !popoverRef.current) {
        return;
      }
      const triggerRect = triggerRef.current.getBoundingClientRect();
      const popRect = popoverRef.current.getBoundingClientRect();
      const margin = 12;
      const gap = 8;

      const spaceBelow = window.innerHeight - triggerRect.bottom;
      const spaceAbove = triggerRect.top;

      let top: number;
      if (spaceBelow >= popRect.height + gap + margin || spaceBelow >= spaceAbove) {
        top = triggerRect.bottom + gap;
      } else {
        top = triggerRect.top - popRect.height - gap;
      }

      // Clamp vertically into viewport
      top = Math.max(margin, Math.min(top, window.innerHeight - popRect.height - margin));

      // Align left with badge, then clamp horizontally into viewport
      let left = triggerRect.left;
      left = Math.max(margin, Math.min(left, window.innerWidth - popRect.width - margin));

      setCoords({ top, left, ready: true });
    };

    updatePosition();
    window.addEventListener('scroll', updatePosition, true);
    window.addEventListener('resize', updatePosition);
    return () => {
      window.removeEventListener('scroll', updatePosition, true);
      window.removeEventListener('resize', updatePosition);
    };
  }, [open]);

  if (!mask) {
    return <span className="muted">—</span>;
  }

  const isDeny = accessType && accessType.toUpperCase().includes('DENY');

  const handleOpen = () => {
    setCoords((prev) => ({ ...prev, ready: false }));
    setOpen(true);
  };

  const handleClose = () => {
    setOpen(false);
  };

  return (
    <span
      ref={triggerRef}
      className="mask-badge-wrap"
      onMouseEnter={handleOpen}
      onMouseLeave={handleClose}
      onFocus={handleOpen}
      onBlur={handleClose}
      tabIndex={0}
    >
      <span className={`mask-badge ${isDeny ? 'deny' : ''}`}>
        {prefixLabel && <span className="mask-prefix">{prefixLabel}</span>}
        <span className="mask-bars" aria-hidden="true">
          {BAR_META.map((b) => {
            const state = mask.summaryBars[b.key] || 'none';
            return (
              <span
                key={b.key}
                className={`mask-bar ${state} ${isDeny && state !== 'none' && state !== 'na' ? 'deny' : ''}`}
              />
            );
          })}
        </span>
        {!compact && <span className="mask-level">{mask.matchedLevelLabel}</span>}
        <code className="mask-hex">{mask.hex}</code>
      </span>

      {open &&
        createPortal(
          <div
            ref={popoverRef}
            className="mask-popover"
            role="tooltip"
            style={{
              top: `${coords.top}px`,
              left: `${coords.left}px`,
              visibility: coords.ready ? 'visible' : 'hidden'
            }}
          >
            <div className="mask-popover-header">
              <div>
                <strong>
                  {isDeny ? '⛔ FileNet DENY Mask' : '🏛️ FileNet CPE Bitmask'} ·{' '}
                  {mask.forFolder ? '📁 Folder' : '📄 Document'}
                </strong>
                <div className="muted" style={{ fontSize: 11 }}>
                  Niveau: <strong>{mask.matchedLevelLabel}</strong> (<code>{mask.matchedLevelCode}</code>)
                </div>
              </div>
              <div style={{ textAlign: 'right' }}>
                <code style={{ fontWeight: 700 }}>{mask.hexFull}</code>
                <div className="muted" style={{ fontSize: 10 }}>
                  dec: {mask.rawMask}
                </div>
              </div>
            </div>

            {(depthLabel || sourceLabel) && (
              <div className="mask-popover-meta">
                {depthLabel && (
                  <div>
                    <strong>Toepassing (InheritableDepth):</strong> {depthLabel}
                  </div>
                )}
                {sourceLabel && (
                  <div>
                    <strong>Herkomst (PermissionSource):</strong> {sourceLabel}
                  </div>
                )}
              </div>
            )}

            <div className="mask-popover-bars-legend">
              {BAR_META.map((b) => {
                const state = mask.summaryBars[b.key] || 'none';
                return (
                  <span key={b.key} className={`mask-legend-item ${state}`}>
                    {b.label.split(' ')[0]}:{' '}
                    {state === 'full' ? '✅' : state === 'partial' ? '🟨' : state === 'na' ? '·' : '—'}
                  </span>
                );
              })}
            </div>

            <div className="mask-popover-section">
              <div className="mask-section-title">
                {isDeny
                  ? `⛔ Expliciet geblokkeerde rechten (${mask.grantedRights.length})`
                  : `✅ Toegekende FileNet rechten (${mask.grantedRights.length})`}
              </div>
              {mask.grantedRights.length === 0 ? (
                <div className="muted">Geen FileNet-bits actief (0x00000000).</div>
              ) : (
                <div className="mask-rights-list">
                  {mask.grantedRights.map((r) => (
                    <div key={r.code} className="mask-right-row">
                      <span>
                        {isDeny ? '⛔' : '✅'} <strong>{r.label}</strong>{' '}
                        <code className="muted">{r.code}</code>
                      </span>
                      <code className="muted" style={{ fontSize: 10 }}>
                        {r.hex}
                      </code>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {!isDeny && mask.missingKeyRights.length > 0 && (
              <div className="mask-popover-section">
                <div className="mask-section-title">
                  ❌ Niet toegestaan (ontbrekende kernrechten)
                </div>
                <div className="mask-rights-list muted">
                  {mask.missingKeyRights.map((r) => (
                    <div key={r.code} className="mask-right-row">
                      <span>
                        ❌ {r.label} <code>{r.code}</code>
                      </span>
                      <code style={{ fontSize: 10 }}>{r.hex}</code>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>,
          document.body
        )}
    </span>
  );
}
