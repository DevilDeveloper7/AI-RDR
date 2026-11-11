// Floating icon navigation, ported from the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/components/Sidebar.jsx) -
// originally wired to this project's real 5 nav items/routes
// (NavSidebar.tsx's own confirmed list: planning/dashboard-vs-backend-
// gap.md's "The left nav has exactly 5 items"), 6 after the Hosts screen
// (2026-11-07 - real host-down alarming gap, backend/host_health.py),
// now 7 with the Live Event Stream (§5.6) - none of these later additions
// are in the team's original M1-M6 design at all. "clock" (already used
// elsewhere in this icon set) is reused rather than inventing new SVG
// path data for a dedicated "pulse/activity" icon - a real, already-
// verified Heroicons path beats guessing at one, and a rolling
// time-ordered feed is a reasonable fit for a clock glyph anyway.
import { NavLink } from 'react-router-dom';

import { useAuth } from '../hooks/useAuth';
import { Icon } from '../lib/icons';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: 'home' },
  { to: '/alerts', label: 'Alerts', icon: 'bell' },
  { to: '/hosts', label: 'Hosts', icon: 'server' },
  { to: '/event-stream', label: 'Live Event Stream', icon: 'clock' },
  { to: '/honey-files', label: 'Honey Files', icon: 'file' },
  { to: '/threat-intelligence', label: 'Threat Intelligence', icon: 'shieldcheck' },
  { to: '/integrations', label: 'Integrations', icon: 'plug' },
] as const;

// System Control Panel (task-breakdown.md S5.7) - administrator only.
// Hidden here rather than merely redirecting a clicked-through analyst
// away (ProtectedRoute's own requiredRole guard still does that too) -
// no point advertising a page most of this nav's users can't open.
const ADMIN_NAV_ITEM = { to: '/control-panel', label: 'Control Panel', icon: 'settings' } as const;

export function Sidebar() {
  const { role } = useAuth();
  const items = role === 'administrator' ? [...NAV_ITEMS, ADMIN_NAV_ITEM] : NAV_ITEMS;

  return (
    <nav className="floatnav" aria-label="Primary">
      {items.map(({ to, label, icon }) => (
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
