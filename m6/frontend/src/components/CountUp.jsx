import { useEffect, useRef, useState } from 'react'
import { reducedMotion } from '../utils/motion.js'

// Animates a real figure from 0 to its actual value, once, when the dashboard first appears.
// The animation never delays or alters data: it only eases the displayed number towards the true value.
// Screen readers always get the final value. Skipped for reduced motion and in tests.
export default function CountUp({ value, enabled = true }) {
  const skip = !enabled || reducedMotion() || import.meta.env.MODE === 'test' || typeof value !== 'number'
  const [n, setN] = useState(skip ? value : 0)
  const shown = useRef(skip ? value : 0)

  useEffect(() => {
    if (skip) { setN(value); shown.current = value; return undefined }
    let raf = 0, cancelled = false
    const from = shown.current, delta = value - from
    const run = () => {
      if (cancelled) return
      const dur = Math.min(900, 420 + Math.abs(delta) * 40)
      let t0 = null
      const tick = (now) => {
        if (t0 === null) t0 = now   // start from the first frame so progress can never be negative
        const p = Math.max(0, Math.min(1, (now - t0) / dur))
        const v = Math.round(from + delta * (1 - Math.pow(1 - p, 3)))   // ease-out cubic
        shown.current = v; setN(v)
        if (p < 1) raf = requestAnimationFrame(tick)
      }
      raf = requestAnimationFrame(tick)
    }
    // Wait for the splash screen to finish so the count is seen, then count.
    const waiting = document.body.classList.contains('splash-on')
    if (waiting) window.addEventListener('ai-rdr:splash-done', run, { once: true }); else run()
    return () => { cancelled = true; cancelAnimationFrame(raf); window.removeEventListener('ai-rdr:splash-done', run) }
  }, [value, skip])

  if (skip) return <>{value}</>
  return (<><span aria-hidden="true">{n}</span><span className="sr">{value}</span></>)
}
