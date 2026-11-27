import { useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import Icon from './Icon.jsx'
import Logo from './Logo.jsx'
import { NAV } from '../routes.js'
import { initialOf, usePrefs, displayName } from '../utils/prefs.js'

// Narrow, icon-only navigation strip fixed to the left edge (a bar along the bottom on phones).
// Names appear as tooltips on hover and keyboard focus. One selection surface glides to the active item.
// `data-tour` attributes are the anchors the guided tour points at.
export default function Sidebar({ activeKey, allConnected }) {
  const prefs = usePrefs()
  const root = useRef(null)
  const [ind, setInd] = useState(null)       // {x, y, w, h} of the active item, relative to the strip
  const [ready, setReady] = useState(false)  // false until first measured, so the selection does not slide in on load

  useLayoutEffect(() => {
    const measure = () => {
      const box = root.current
      const el = box?.querySelector('a.on')
      if (!el) { setInd(null); return }
      const r = el.getBoundingClientRect(), p = box.getBoundingClientRect()
      setInd({ x: r.left - p.left, y: r.top - p.top, w: r.width, h: r.height })
    }
    measure()
    const raf = requestAnimationFrame(() => setReady(true))
    window.addEventListener('resize', measure)
    return () => { cancelAnimationFrame(raf); window.removeEventListener('resize', measure) }
  }, [activeKey])
  useEffect(() => { document.fonts?.ready?.then(() => window.dispatchEvent(new Event('resize'))) }, [])

  const tip = (n) => (n.key === 'integrations' && allConnected ? 'Integrations · all core services online' : n.label)
  return (
    <aside className="side" ref={root} data-tour="nav">
      <span className={`nav-ind${ind ? ' show' : ''}${ready ? ' ready' : ''}`} aria-hidden="true"
            style={ind ? { transform: `translate(${ind.x}px, ${ind.y}px)`, width: ind.w, height: ind.h } : undefined} />
      <Link to="/" className="logo" aria-label="AI-RDR dashboard" data-tip="AI-RDR"><Logo size={28} /></Link>
      <nav aria-label="Primary">
        <div className="grp">
          {NAV.map((n) => (
            <Link key={n.key} to={n.to} className={activeKey === n.key ? 'on' : undefined} aria-label={n.label} data-tip={tip(n)}
                  aria-current={activeKey === n.key ? 'page' : undefined}><Icon name={n.icon} /></Link>
          ))}
        </div>
        <div className="grp end">
          <Link to="/profile" className={`me${activeKey === 'profile' ? ' on' : ''}`} aria-label="Profile and settings" data-tip={`Profile · ${displayName(prefs.fullName)}`}
                aria-current={activeKey === 'profile' ? 'page' : undefined} data-tour="nav-profile"><span className="av">{initialOf(prefs.fullName)}</span></Link>
        </div>
      </nav>
    </aside>
  )
}
