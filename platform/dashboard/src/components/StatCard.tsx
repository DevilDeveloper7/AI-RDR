// Ported from the team's M6 design (components/StatCard.jsx) - a KPI
// tile in the new card language. `value` accepts `undefined` (loading)
// the same way this project's existing KpiTile already did.
import type { ReactNode } from 'react';

export function StatCard({
  label,
  value,
  crit,
  muted,
}: {
  label: string;
  value?: ReactNode;
  crit?: boolean;
  muted?: boolean;
}) {
  return (
    <div className={`card stat c3${crit ? ' crit' : ''}`}>
      <small>{label}</small>
      <b style={muted ? { fontSize: 15, fontWeight: 500, color: 'var(--text-secondary)' } : undefined}>
        {value ?? '—'}
      </b>
    </div>
  );
}
