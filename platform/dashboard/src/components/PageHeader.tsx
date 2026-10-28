// Ported from the team's M6 design (components/PageHeader.jsx), minus its
// always-on SearchBox - that box had no real backend search behind it in
// their design; pages here that have a real search (Alerts) keep their
// own, already-wired input instead of a decorative duplicate.
import type { ReactNode } from 'react';

import { Icon } from '../lib/icons';

export function PageHeader({
  title,
  sub,
  back,
  children,
}: {
  title: string;
  sub?: string;
  back?: { label: string; onClick: () => void };
  children?: ReactNode;
}) {
  return (
    <>
      {back && (
        <div className="mb-1">
          <button type="button" className="back" onClick={back.onClick}>
            <Icon name="back" />
            {back.label}
          </button>
        </div>
      )}
      <div className="ph">
        <div className="ttl">
          <h2>{title}</h2>
          {sub && <p>{sub}</p>}
        </div>
        {children && <div className="sp">{children}</div>}
      </div>
    </>
  );
}
