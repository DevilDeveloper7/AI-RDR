// Dark-theme toggle (design-review follow-up, 2026-10-29). The resolved
// theme is system-preference-aware by default - tokens.css's own
// @media(prefers-color-scheme:dark) block handles that with zero JS
// involvement. This hook only owns the EXPLICIT override: once a user
// picks light or dark directly, that choice is written to
// document.documentElement's data-theme attribute (which tokens.css's
// :root[data-theme="dark"]/:not([data-theme="light"]) selectors key
// off) and persisted to localStorage so it survives a reload.
//
// index.html has its own tiny inline script that applies the persisted
// choice before React even mounts, specifically to avoid a flash of the
// wrong theme on load - this hook's own first render must read the SAME
// already-applied state back out (from the DOM attribute, not
// re-deriving it) rather than risk a mismatched render on mount.
import { useCallback, useEffect, useState } from 'react';

const STORAGE_KEY = 'airdr-theme';

type Theme = 'light' | 'dark';

function systemPrefersDark(): boolean {
  return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false;
}

function resolveInitialTheme(): Theme {
  const attr = document.documentElement.getAttribute('data-theme');
  if (attr === 'light' || attr === 'dark') return attr;
  return systemPrefersDark() ? 'dark' : 'light';
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(resolveInitialTheme);

  // Keeps this hook's state in sync if the OS-level preference changes
  // while the explicit override is still unset (data-theme absent) -
  // without this, a user who never explicitly chose a theme would see
  // the toggle icon lag behind a live OS dark/light switch.
  useEffect(() => {
    if (document.documentElement.hasAttribute('data-theme')) return;
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => setTheme(media.matches ? 'dark' : 'light');
    media.addEventListener('change', onChange);
    return () => media.removeEventListener('change', onChange);
  }, []);

  const toggleTheme = useCallback(() => {
    const next: Theme = theme === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem(STORAGE_KEY, next);
    setTheme(next);
  }, [theme]);

  return { theme, toggleTheme };
}
