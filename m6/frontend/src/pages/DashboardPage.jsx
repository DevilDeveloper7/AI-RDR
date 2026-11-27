import { Link, useNavigate } from 'react-router-dom'
import AlertTable from '../components/AlertTable.jsx'
import { ReputationBadge, SeverityLegend } from '../components/Badge.jsx'
import HoneyTable from '../components/HoneyTable.jsx'
import PageHeader from '../components/PageHeader.jsx'
import CountUp from '../components/CountUp.jsx'
import MetricTile, { Meter } from '../components/MetricTile.jsx'
import { useApi } from '../hooks/useApi.js'
import { useEntrance } from '../hooks/useEntrance.js'
import { m6 } from '../services/api.js'
import { fmtTime, shortHash } from '../utils/format.js'

const failed = (api, retry) => (
  <div className="pad mut">{api.error ? <>{api.error.message}{api.error.retryable && retry && <> <button className="link" onClick={retry}>Retry</button></>}</> : 'Loading…'}</div>
)

export default function DashboardPage() {
  const navigate = useNavigate()
  const alerts = useApi(() => m6.alerts({ page_size: 5 }), [])
  const honey = useApi(() => m6.honeyFiles(), [])
  const intel = useApi(() => m6.intel({ limit: 4 }), [])
  const activity = useApi(() => m6.activity(5), [])
  const s = alerts.data?.summary
  const h = honey.data?.summary
  const last = alerts.data?.meta.reference_time
  const enter = useEntrance(!!alerts.data)

  return (
    <section className={`screen${enter ? ' enter' : ''}`}>
      <PageHeader title="Dashboard" sub={last ? `Monitoring active · last telemetry ${fmtTime(last)}` : 'Monitoring active'} />
      <div className="grid">
        <div className="metrics c12" data-tour="summary">
          <MetricTile className="m-active" anim={0} label="Active Alerts" to="/alerts?response_state=Frozen"
            value={s ? <CountUp value={s.active} enabled={enter} /> : '—'}
            hint={s ? (s.active === 0 ? 'No alerts need attention' : `${s.critical} of ${s.active} critical`) : undefined}
            meter={s && s.active > 0 ? <Meter value={s.critical} total={s.active} label={`${s.critical} of ${s.active} active alerts are critical`} /> : null} />
          <MetricTile className="m-critical" anim={1} label="Critical Alerts" crit to="/alerts?severity=Critical&response_state=Frozen"
            value={s ? <CountUp value={s.critical} enabled={enter} /> : '—'} hint="Critical alerts that are still frozen" />
          <MetricTile className="m-honey" anim={2} label="Honey Files" to="/honey-files"
            value={h ? <><CountUp value={h.total_files} enabled={enter} /> · <CountUp value={h.triggered} enabled={enter} /> triggered</> : '—'}
            hint="Decoy files being watched"
            meter={h ? <Meter kind="segments" value={h.triggered} total={h.total_files} label={`${h.triggered} of ${h.total_files} honey files triggered`} /> : null} />
          <MetricTile className="m-systems" anim={3} label="Systems Monitored" to="/honey-files"
            value={h ? <><CountUp value={h.monitored_hosts} enabled={enter} /> of <CountUp value={h.total_hosts} enabled={enter} /> hosts</> : '—'}
            hint="Hosts with the file watcher active"
            meter={h ? <Meter kind="segments" tone="ok" value={h.monitored_hosts} total={h.total_hosts} label={`${h.monitored_hosts} of ${h.total_hosts} hosts monitored`} /> : null} />
        </div>

        <div className="card c12" data-tour="feed" data-anim="" style={{ '--i': 4 }}>
          <h3>Live Alert Feed<SeverityLegend /><span>Select an alert to investigate</span></h3>
          {alerts.data
            ? <AlertTable alerts={alerts.data.items} variant="feed" enter={enter} onSelect={(a) => navigate(`/alerts/${a.id}`, { state: { from: 'dashboard' } })} />
            : failed(alerts, alerts.reload)}
        </div>

        <div className="card c6" data-anim="" style={{ '--i': 9 }}>
          <h3>Monitored honey files<span>{h ? `inotify: active on ${h.monitored_hosts} of ${h.total_hosts} hosts` : <Link to="/honey-files">View all</Link>}</span></h3>
          {honey.data ? <HoneyTable items={honey.data.items} compact /> : failed(honey, honey.reload)}
        </div>

        <div className="card c6" data-anim="" style={{ '--i': 10 }}>
          <h3>Threat Intelligence Context<span>Enrichment only</span></h3>
          {intel.data ? (
            <div className="tw tight"><table>
              <thead><tr><th>Indicator</th><th>Type</th><th>Reputation</th><th>Checked</th></tr></thead>
              <tbody>
                {intel.data.items.map((t) => (
                  <tr key={t.indicator} className="row" tabIndex={0}
                      onClick={() => navigate('/threat-intelligence', { state: { indicator: t.indicator } })}
                      onKeyDown={(e) => e.key === 'Enter' && navigate('/threat-intelligence', { state: { indicator: t.indicator } })}>
                    <td className="mono" title={t.indicator}>{shortHash(t.indicator)}</td><td>{t.type}</td>
                    <td><ReputationBadge reputation={t.reputation} /></td><td className="mono">{fmtTime(t.last_checked)}</td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          ) : failed(intel, intel.reload)}
        </div>

        <div className="card c12">
          <h3 className="rule">Recent Response Activity</h3>
          <div className="pad" style={{ paddingTop: 24 }}>
            {activity.data ? (
              <ul className="tl big">
                {activity.data.items.map((r, i) => (
                  <li key={i} className={i < 1 ? 'hot' : undefined}>
                    <time>{fmtTime(r.timestamp)}</time>
                    <span><b>{r.event}</b> <span className="mut">· {r.detail} · {r.alert_id}</span></span>
                  </li>
                ))}
              </ul>
            ) : <span className="mut">{activity.error ? activity.error.message : 'Loading…'}</span>}
          </div>
        </div>
      </div>
    </section>
  )
}
