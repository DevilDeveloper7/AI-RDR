import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import ExperiencePicker from './ExperiencePicker.jsx'
import Logo from './Logo.jsx'
import { useToast } from './Toast.jsx'
import { TOURS } from '../onboarding/tourSteps.js'
import { chooseLevel, endTour, goTo, startTour, tourFor, useTour } from '../onboarding/tourStore.js'
import { reducedMotion } from '../utils/motion.js'
import { setPrefs, usePrefs } from '../utils/prefs.js'

const PAD = 8      // space around the spotlighted element
const GAP = 14     // space between spotlight and explanation
const EDGE = 12    // minimum distance from the screen edge

export default function Onboarding() {
  const prefs = usePrefs()
  const tour = useTour()
  return (
    <>
      {prefs.experience == null && <FirstLaunch />}
      {tour.level && prefs.experience != null && <Tour key={tour.level} />}
    </>
  )
}

// First launch: choose a level. Skipping is always possible and is remembered, so the question is not asked again.
function FirstLaunch() {
  const toast = useToast()
  const [level, setLevel] = useState('beginner')
  const box = useRef(null)
  useEffect(() => { box.current?.focus() }, [])
  const skip = () => { chooseLevel('experienced'); toast('Skipped. You can change this any time in your profile or from Help.') }
  const go = () => { chooseLevel(level); startTour(level) }
  useEffect(() => {
    const onKey = (e) => e.key === 'Escape' && skip()
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])
  return (
    <div className="welcome-ov">
      <div className="welcome-box" role="dialog" aria-modal="true" aria-labelledby="wb-t" tabIndex={-1} ref={box}>
        <Logo size={34} />
        <h2 id="wb-t">Welcome to AI-RDR</h2>
        <p className="mut">How familiar are you with security consoles like this one? This sets how much guidance you see. You can change it later.</p>
        <ExperiencePicker value={level} onChange={setLevel} name="first-experience" />
        <div className="acts end">
          <button className="btn" onClick={skip}>Skip</button>
          <button className="btn p" onClick={go}>{level === 'experienced' ? 'Open dashboard' : 'Continue'}</button>
        </div>
      </div>
    </div>
  )
}

// The tour: dims the page, spotlights the real element and explains it. Navigates to the page each step lives on.
function Tour() {
  const tour = useTour()
  const steps = TOURS[tour.level]
  const step = steps[tour.index]
  const last = tour.index === steps.length - 1
  const navigate = useNavigate()
  const { pathname } = useLocation()
  const [rect, setRect] = useState(null)       // spotlight rectangle, or null when the step has no (visible) target
  const [ready, setReady] = useState(false)    // the step's page is open and its target has been looked for
  const pop = useRef(null)
  const next = useRef(null)
  const [place, setPlace] = useState({ left: 0, top: 0, arrow: null })

  const close = useCallback(() => { endTour(); }, [])
  const finish = useCallback(() => { endTour(); navigate('/') }, [navigate])

  // 1. Go to the step's page.
  useEffect(() => {
    setReady(false); setRect(null)
    if (step.route && pathname !== step.route) navigate(step.route)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tour.index])

  // 2. Once on the right page, wait (briefly) for the target to exist, scroll it into view and measure it.
  useEffect(() => {
    if (step.route && pathname !== step.route) return undefined
    let cancelled = false
    let tries = 0
    const reduce = reducedMotion()
    const measure = (scroll = false) => {
      const el = step.target ? document.querySelector(step.target) : null
      if (!el) return false
      const r = el.getBoundingClientRect()
      if (r.width <= 0 || r.height <= 0) return false
      if (scroll) el.scrollIntoView({ block: 'center', behavior: reduce ? 'auto' : 'smooth' })
      setRect({ left: r.left, top: r.top, width: r.width, height: r.height })
      return true
    }
    const find = () => {
      if (cancelled) return
      const found = !!step.target && measure(true)
      if (found || !step.target || ++tries > 30) { if (!found) setRect(null); setReady(true); return }
      setTimeout(find, 100)
    }
    find()
    // Keep the spotlight attached while the page scrolls or resizes.
    let raf = 0
    const update = () => { cancelAnimationFrame(raf); raf = requestAnimationFrame(() => { if (step.target) measure() }) }
    window.addEventListener('resize', update); window.addEventListener('scroll', update, true)
    const settle = setTimeout(update, 450) // after the smooth scroll finishes
    return () => { cancelled = true; cancelAnimationFrame(raf); clearTimeout(settle); window.removeEventListener('resize', update); window.removeEventListener('scroll', update, true) }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tour.index, pathname])

  // 3. Place the explanation next to the spotlight (or centre it).
  useLayoutEffect(() => {
    if (!ready || !pop.current) return
    const vw = window.innerWidth, vh = window.innerHeight
    const w = pop.current.offsetWidth, h = pop.current.offsetHeight
    if (!rect) { setPlace({ left: (vw - w) / 2, top: Math.max(EDGE, (vh - h) / 2), arrow: null }); return }
    const box = { l: rect.left - PAD, t: rect.top - PAD, r: rect.left + rect.width + PAD, b: rect.top + rect.height + PAD }
    const room = { right: vw - box.r, left: box.l, bottom: vh - box.b, top: box.t }
    const fits = { right: room.right >= w + GAP + EDGE, left: room.left >= w + GAP + EDGE, bottom: room.bottom >= h + GAP + EDGE, top: room.top >= h + GAP + EDGE }
    const order = [step.placement, 'bottom', 'top', 'right', 'left'].filter(Boolean)
    const side = order.find((s) => fits[s])
    const clamp = (v, lo, hi) => Math.max(lo, Math.min(v, hi))
    if (!side) {
      // The element fills the screen: dock the explanation to the edge with most room, over the element.
      const top = room.bottom >= room.top ? vh - h - EDGE - 72 : EDGE + 8
      setPlace({ left: (vw - w) / 2, top: clamp(top, EDGE, vh - h - EDGE), arrow: null }); return
    }
    const cx = rect.left + rect.width / 2, cy = rect.top + rect.height / 2
    let left, top, arrow
    if (side === 'right' || side === 'left') {
      left = side === 'right' ? box.r + GAP : box.l - GAP - w
      top = clamp(cy - h / 2, EDGE, vh - h - EDGE)
      arrow = { side, offset: clamp(cy - top, 18, h - 18) }
    } else {
      top = side === 'bottom' ? box.b + GAP : box.t - GAP - h
      left = clamp(cx - w / 2, EDGE, vw - w - EDGE)
      arrow = { side, offset: clamp(cx - left, 18, w - 18) }
    }
    setPlace({ left, top, arrow })
  }, [ready, rect, tour.index, step.placement])

  useEffect(() => { if (ready) next.current?.focus({ preventScroll: true }) }, [ready, tour.index])
  useEffect(() => {
    const onKey = (e) => {
      if (e.key === 'Escape') close()
      if (e.key === 'ArrowRight' && !last) goTo(tour.index + 1)
      if (e.key === 'ArrowLeft' && tour.index > 0) goTo(tour.index - 1)
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [close, last, tour.index])

  return (
    <div className="tour" aria-live="polite">
      <div className="tour-block" onClick={(e) => e.stopPropagation()} />
      {rect
        ? <div className="tour-spot" style={{ left: rect.left - PAD, top: rect.top - PAD, width: rect.width + PAD * 2, height: rect.height + PAD * 2 }} />
        : <div className="tour-dim" />}
      <div ref={pop} className={`tour-pop${ready ? ' on' : ''}`} role="dialog" aria-modal="true" aria-labelledby="tour-t" style={{ left: place.left, top: place.top }}>
        {place.arrow && <span className={`tour-arrow ${place.arrow.side}`} style={place.arrow.side === 'left' || place.arrow.side === 'right' ? { top: place.arrow.offset } : { left: place.arrow.offset }} />}
        <small className="mut">Step {tour.index + 1} of {steps.length}</small>
        <h3 id="tour-t">{step.title}</h3>
        <p>{step.body}</p>
        <div className="acts between">
          <button className="link flush" onClick={close}>Skip tour</button>
          <span className="acts">
            {tour.index > 0 && <button className="btn sm" onClick={() => goTo(tour.index - 1)}>Back</button>}
            <button ref={next} className="btn p sm" onClick={() => (last ? finish() : goTo(tour.index + 1))}>{last ? 'Finish' : 'Next'}</button>
          </span>
        </div>
      </div>
    </div>
  )
}

// Re-exported so other screens can offer "Replay tour" / "Change level" with the same behaviour.
export function useGuidance() {
  const prefs = usePrefs()
  const toast = useToast()
  return {
    level: prefs.experience || 'experienced',
    setLevel: (level) => { setPrefs({ experience: level }); toast(`Experience level set to ${level}`) },
    replay: () => startTour(prefs.experience || 'experienced', { replay: true }),
    tourFor,
  }
}
