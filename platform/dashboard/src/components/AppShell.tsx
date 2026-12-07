// Shell: logo + floating nav (Sidebar) + main column, ported from the
// team's M6 design (DevilDeveloper7/AI-RDR, m6/frontend/src/components/
// AppShell.jsx). The team's shell has no sign-out/live-status affordance
// (no login in their M6 scope at all); this project's real JWT auth and
// SSE connection state keep a minimal top-right strip instead of a full
// Profile page, which isn't otherwise part of this port.
import { Link, Outlet } from 'react-router-dom';

import logoSymbol from '../assets/brand/ai-rdr-symbol.svg';
import { useAIRDREventStream } from '../hooks/useAIRDREventStream';
import { useAuth } from '../hooks/useAuth';
import { useTheme } from '../hooks/useTheme';
import { Icon } from '../lib/icons';
import { Sidebar } from './Sidebar';

export function AppShell() {
  const { username, role, logout } = useAuth();
  const { connected } = useAIRDREventStream(true);
  const { theme, toggleTheme } = useTheme();

  return (
    <>
      <Link to="/" className="logo" aria-label="AI-RDR dashboard">
        <img src={logoSymbol} alt="AI-RDR" />
      </Link>
      <Sidebar />
      <div className="topbar">
        <span className={`dot${connected ? ' live' : ''}`} />
        {connected ? 'Live' : 'Reconnecting…'}
        <span className="mut">
          {username} ({role})
        </span>
        <button
          type="button"
          className="theme-toggle"
          aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          title={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
          onClick={toggleTheme}
        >
          <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
        </button>
        <button type="button" onClick={logout}>
          Sign out
        </button>
      </div>
      <main className="airdr-main">
        <Outlet />
      </main>
    </>
  );
}
