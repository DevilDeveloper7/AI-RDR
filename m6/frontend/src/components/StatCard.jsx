import { Link } from 'react-router-dom'

// One figure in a summary strip. Pass `to` to make it a real link (keyboard focusable, Enter activates it).
export default function StatCard({ label, value, crit, to }) {
  const className = `stat${crit ? ' crit' : ''}${to ? ' stat-link' : ''}`
  const body = (<><small>{label}</small><b>{value}</b></>)
  return to ? <Link to={to} className={className}>{body}</Link> : <div className={className}>{body}</div>
}
