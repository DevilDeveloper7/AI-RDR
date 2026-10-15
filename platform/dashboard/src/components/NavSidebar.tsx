// Left nav - task F0.4. Exactly the 5 real items, in the real order,
// confirmed directly from the Figma Alerts screen's own nav instances
// (planning/dashboard-vs-backend-gap.md: "The left nav has exactly 5
// items (Dashboard, Alerts, Honey Files, Threat Intelligence,
// Integrations) - confirmed directly in the Alerts screen's own layout
// (`backend` instances #43:2722-#43:2726, componentProperties.Text)").
import { Bell, FileLock2, LayoutDashboard, Plug, ShieldAlert } from 'lucide-react';
import { NavLink } from 'react-router-dom';

const NAV_ITEMS = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/alerts', label: 'Alerts', icon: Bell },
  { to: '/honey-files', label: 'Honey Files', icon: FileLock2 },
  { to: '/threat-intelligence', label: 'Threat Intelligence', icon: ShieldAlert },
  { to: '/integrations', label: 'Integrations', icon: Plug },
] as const;

export function NavSidebar() {
  return (
    <aside className="flex h-screen w-60 flex-col border-r border-iron bg-white p-3">
      <div className="mb-4 flex items-center gap-2 px-2 py-1">
        <div className="flex h-6 w-6 items-center justify-center rounded-md bg-thunderbird text-xs font-bold text-white">
          R
        </div>
        <span className="text-sm font-semibold text-gray-900">AI-RDR</span>
      </div>
      <nav className="flex flex-col gap-0.5">
        {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            end={to === '/'}
            className={({ isActive }) =>
              `flex items-center gap-2.5 rounded-md px-2.5 py-2 text-sm font-medium transition-colors ${
                isActive ? 'bg-thunderbird/10 text-thunderbird' : 'text-gray-600 hover:bg-athens-gray'
              }`
            }
          >
            <Icon size={16} />
            {label}
          </NavLink>
        ))}
      </nav>
    </aside>
  );
}
