import { Link } from 'react-router-dom'
import Icon from './Icon.jsx'
import SearchBox from './SearchBox.jsx'
import { usePwa } from '../utils/pwa.js'

// Top bar to the right of the navigation strip: search on the left, Help and Install on the right.
export default function AppHeader({ onInstall, helpActive }) {
  const pwa = usePwa()
  return (
    <header className="topbar">
      <SearchBox />
      <div className="tools">
        <Link to="/help" className={`tool${helpActive ? ' on' : ''}`} aria-label="Help" data-tip="Help" data-tour="nav-help" aria-current={helpActive ? 'page' : undefined}><Icon name="help" /></Link>
        {!pwa.installed && (
          <button type="button" className="btn install" onClick={onInstall} data-tip="Install AI-RDR as an app">
            <Icon name="download" /><span aria-hidden="true">Install</span><span className="sr">Install app</span>
          </button>
        )}
      </div>
    </header>
  )
}
