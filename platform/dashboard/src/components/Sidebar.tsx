// Floating icon navigation, ported from the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/components/Sidebar.jsx) -
// wired to this project's real 5 nav items/routes (NavSidebar.tsx's own
// confirmed list: planning/dashboard-vs-backend-gap.md's "The left nav
// has exactly 5 items"), not the team's M1-M6 module concept this
// backend doesn't have.
import { NavLink } from 'react-router-dom';

import { Icon } from '../lib/icons';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: 'home' },
  { to: '/alerts', label: 'Alerts', icon: 'bell' },
  { to: '/honey-files', label: 'Honey Files', icon: 'file' },
  { to: '/threat-intelligence', label: 'Threat Intelligence', icon: 'shieldcheck' },
  { to: '/integrations', label: 'Integrations', icon: 'plug' },
] as const;

export function Sidebar() {
  return (
    <nav className="floatnav" aria-label="Primary">
      {NAV_ITEMS.map(({ to, label, icon }) => (
        <NavLink
          key={to}
          to={to}
          end={to === '/'}
          aria-label={label}
          title={label}
          className={({ isActive }) => (isActive ? 'on' : undefined)}
        >
          <Icon name={icon} />
        </NavLink>
      ))}
    </nav>
  );
}
