import { useEffect, useState } from 'react'
import { Outlet, matchPath, useLocation } from 'react-router-dom'
import AppHeader from './AppHeader.jsx'
import InstallDialog from './InstallDialog.jsx'
import Onboarding from './Onboarding.jsx'
import Sidebar from './Sidebar.jsx'
import StatusBanners from './StatusBanners.jsx'
import { useApi } from '../hooks/useApi.js'
import { m6 } from '../services/api.js'
import { ROUTES } from '../routes.js'
import { promptInstall, usePwa } from '../utils/pwa.js'

export default function AppShell() {
  const { pathname } = useLocation()
  const pwa = usePwa()
  const [installOpen, setInstallOpen] = useState(false)
  const route = ROUTES.find((r) => matchPath({ path: r.path, end: true }, pathname)) || ROUTES[0]
  // Integration status API: the Integrations item only mentions "all core services online" when every module reports Connected.
  const integrations = useApi(() => m6.integrations(), [])
  const allConnected = !!integrations.data && integrations.data.components.every((c) => c.status === 'Connected')
  // Pages scroll inside the content area, so reset that (not the window) when the route changes.
  useEffect(() => { document.getElementById('main')?.scrollTo?.(0, 0) }, [pathname])

  const install = () => { if (pwa.canPrompt) promptInstall(); else setInstallOpen(true) }

  return (
    <div className="app">
      <a className="skip" href="#main">Skip to content</a>
      <Sidebar activeKey={route.nav} allConnected={allConnected} />
      <div className="sheet">
        <AppHeader onInstall={install} helpActive={route.nav === 'help'} />
        <main id="main">
          <StatusBanners />
          <Outlet />
        </main>
      </div>
      <InstallDialog open={installOpen} onClose={() => setInstallOpen(false)} />
      <Onboarding />
    </div>
  )
}
