import { Link } from 'react-router-dom'

// Proportion drawn from real figures only. kind "segments": one segment per item (e.g. each honey file); "line": one bar.
export function Meter({ kind = 'line', value, total, tone = 'red', label }) {
  const t = Number(total) || 0, v = Math.max(0, Math.min(Number(value) || 0, t))
  if (!t) return null
  if (kind === 'segments' && t <= 24) {
    return (
      <span className={`meter seg ${tone}`} role="img" aria-label={label}>
        {Array.from({ length: t }, (_, i) => <i key={i} className={i < v ? 'f' : undefined} />)}
      </span>
    )
  }
  return <span className={`meter line ${tone}`} role="img" aria-label={label}><i style={{ width: `${(v / t) * 100}%` }} /></span>
}

// One cell of the dashboard summary. Same anatomy for all four: label, figure, supporting line, footer.
// Label and figure keep the label-then-value structure the rest of the app and its tests rely on.
export default function MetricTile({ label, value, to, className = '', crit, hint, meter, anim }) {
  const body = (
    <>
      <small>{label}</small>
      <b>{value}</b>
      {hint && <span className="hint">{hint}</span>}
      {meter && <span className="m-foot">{meter}</span>}
      <span className="go" aria-hidden="true">→</span>
    </>
  )
  const props = { className: `metric${crit ? ' crit' : ''} ${className}`.trim(), ...(anim != null ? { 'data-anim': '', style: { '--i': anim } } : {}) }
  return to ? <Link to={to} {...props}>{body}</Link> : <div {...props}>{body}</div>
}
