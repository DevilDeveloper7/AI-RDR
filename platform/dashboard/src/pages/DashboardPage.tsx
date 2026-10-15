// Task F1.2 - real Dashboard screen. Design pulled directly (image
// export, node 25:10996 - structured-data API was 429-rate-limited at
// build time): 4 KPI tiles (Active Alerts, Critical Alerts, Honey
// Files, Systems Monitored), a Live Alert Feed table, a Honey-File
// Status card, a Threat Intelligence Context table, and a Recent
// Response Activity timeline.
//
// Deliberately built here: the 2 KPI tiles with real backend data
// (Active/Critical Alerts, GET /api/dashboard/summary) and the Live
// Alert Feed table (GET /api/actions, most recent first). Deliberately
// NOT built: Honey-File Status card, Threat Intelligence Context table,
// Recent Response Activity timeline, and the Honey Files/Systems
// Monitored KPI tiles' real numbers - none have a real backend data
// source yet (B1.2 Threat Intel, B1.3 Honey Files, B1.4 Integrations are
// all still open). The two unavailable KPI tiles render an explicit
// "Not available yet" placeholder, not a fabricated 0 or 6 - this
// project's entire discipline has been "never fabricate data," and the
// one place a human looks at a dashboard number is not where to break
// that.
import { useNavigate } from 'react-router-dom';

import { detectionTypeLabel, SeverityBadge, StatusBadge } from '../components/Badges';
import { useActions, useDashboardSummary } from '../lib/queries';

export function DashboardPage() {
  const navigate = useNavigate();
  const summary = useDashboardSummary();
  const feed = useActions({ limit: 5 });

  return (
    <div>
      <h1 className="mb-1 text-lg font-semibold text-gray-900">Dashboard</h1>
      <p className="mb-4 text-sm text-gray-500">Monitoring active</p>

      <div className="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-4">
        <KpiTile label="Active Alerts" value={summary.data?.active_alerts_count} loading={summary.isLoading} />
        <KpiTile
          label="Critical Alerts"
          value={summary.data?.critical_alerts_count}
          loading={summary.isLoading}
          accent
        />
        <UnavailableKpiTile label="Honey Files" note="Honey-file registry not wired to the backend yet" />
        <UnavailableKpiTile label="Systems Monitored" note="No fleet/host model exists yet" />
      </div>

      {summary.error && <p className="mb-4 text-sm text-thunderbird">{summary.error.message}</p>}

      <div className="rounded-lg border border-iron bg-white">
        <div className="flex items-center justify-between border-b border-iron px-4 py-3">
          <h2 className="font-medium text-gray-900">Live Alert Feed</h2>
          <button type="button" onClick={() => navigate('/alerts')} className="text-xs text-gray-500 hover:text-gray-800">
            View all
          </button>
        </div>
        {feed.isLoading && <p className="px-4 py-3 text-sm text-gray-500">Loading…</p>}
        {feed.error && <p className="px-4 py-3 text-sm text-thunderbird">{feed.error.message}</p>}
        {feed.data && (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-iron bg-athens-gray text-xs font-medium uppercase text-gray-500">
              <tr>
                <th className="px-4 py-2">Severity</th>
                <th className="px-4 py-2">Detection</th>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Host</th>
                <th className="px-4 py-2">Process / activity</th>
                <th className="px-4 py-2">State</th>
              </tr>
            </thead>
            <tbody>
              {feed.data.actions.map((a) => (
                <tr
                  key={a.action_id}
                  onClick={() => navigate(`/alerts/${a.action_id}/response`)}
                  className="cursor-pointer border-b border-iron last:border-0 hover:bg-athens-gray/60"
                >
                  <td className="px-4 py-2">
                    <SeverityBadge riskTier={a.trigger.risk_tier} />
                  </td>
                  <td className="px-4 py-2 text-gray-700">
                    {detectionTypeLabel(a.trigger)}
                    <div className="font-mono text-xs text-gray-400">{a.action_id.slice(0, 10)}</div>
                  </td>
                  <td className="px-4 py-2 text-xs text-gray-500">
                    {new Date(a.created_at).toLocaleTimeString()}
                  </td>
                  <td className="px-4 py-2 text-gray-700">{a.host}</td>
                  <td className="px-4 py-2 text-gray-700">{a.entity}</td>
                  <td className="px-4 py-2">
                    <StatusBadge status={a.status} />
                  </td>
                </tr>
              ))}
              {feed.data.actions.length === 0 && (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-sm text-gray-500">
                    No alerts yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function KpiTile({ label, value, loading, accent }: { label: string; value?: number; loading: boolean; accent?: boolean }) {
  return (
    <div className="rounded-lg border border-iron bg-white p-4">
      <p className="mb-1 text-xs text-gray-500">{label}</p>
      <p className={`text-2xl font-semibold ${accent ? 'text-thunderbird' : 'text-gray-900'}`}>
        {loading ? '…' : (value ?? '—')}
      </p>
    </div>
  );
}

function UnavailableKpiTile({ label, note }: { label: string; note: string }) {
  return (
    <div className="rounded-lg border border-dashed border-iron bg-athens-gray/60 p-4" title={note}>
      <p className="mb-1 text-xs text-gray-400">{label}</p>
      <p className="text-sm font-medium text-gray-400">Not available yet</p>
    </div>
  );
}
