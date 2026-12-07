// Ported from the team's M6 design (components/StatCard.jsx) - a KPI
// tile in the new card language. `value` accepts `undefined` (loading)
// the same way this project's existing KpiTile already did.
import type { ReactNode } from 'react';

export function StatCard({
  label,
  value,
  crit,
  muted,
  onClick,
}: {
  label: string;
  value?: ReactNode;
  crit?: boolean;
  muted?: boolean;
  onClick?: () => void;
}) {
  return (
    <div
      className={`card stat c3${crit ? ' crit' : ''}${onClick ? ' row' : ''}`}
      role={onClick ? 'button' : undefined}
      tabIndex={onClick ? 0 : undefined}
      onClick={onClick}
      onKeyDown={
        onClick
          ? (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onClick();
              }
            }
          : undefined
      }
    >
      <small>{label}</small>
      <b style={muted ? { fontSize: 15, fontWeight: 500, color: 'var(--text-secondary)' } : undefined}>
        {value ?? '—'}
      </b>
    </div>
  );
}
