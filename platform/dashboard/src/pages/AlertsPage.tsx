// Task F1.1 - real Alerts screen. Design pulled directly (image export,
// node 43:1924 - the Figma structured-data API was 429-rate-limited at
// build time, the image-export endpoint is a separate quota): search box
// + 5 filter dropdowns (Severity/Detection type/Response state/Host/Time
// range) + Reset; table columns Severity/Alert ID/Detection type/Host/
// Process-activity/Timestamp/Response state/Status-action; pagination
// "Showing 1-20 of 80". Matches planning/dashboard-vs-backend-gap.md's
// own confirmed structure exactly.
//
// "Detection type" and "Response state" dropdowns are client-side-
// computed option lists (signal/status), not server-enumerated - the
// real backend has no "list distinct values" endpoint, and the small,
// fixed vocabularies (2 signal values this UI cares about, 4 statuses)
// don't need one.
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { detectionTypeLabel, SeverityBadge, StatusBadge } from '../components/Badges';
import { useActions } from '../lib/queries';
import type { ActionStatus } from '../lib/types';

const PAGE_SIZE = 20;

const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low'] as const;
const SIGNAL_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'honeyfile', label: 'Honey-File Trigger' },
  { value: 'ml_anomaly', label: 'ML Behavioural Detection' },
  { value: 'threat_intel', label: 'Threat Intelligence Match' },
];
const STATUS_OPTIONS: ActionStatus[] = ['pending_approval', 'executed', 'denied', 'undone'];

export function AlertsPage() {
  const navigate = useNavigate();
  const [search, setSearch] = useState('');
  const [riskTier, setRiskTier] = useState('');
  const [signal, setSignal] = useState('');
  const [status, setStatus] = useState('');
  const [host, setHost] = useState('');
  const [page, setPage] = useState(0);

  const params = useMemo(
    () => ({
      limit: PAGE_SIZE,
      offset: page * PAGE_SIZE,
      search: search || undefined,
      risk_tier: riskTier || undefined,
      signal: signal || undefined,
      status: (status || undefined) as ActionStatus | undefined,
      host: host || undefined,
    }),
    [search, riskTier, signal, status, host, page]
  );

  const { data, isLoading, error } = useActions(params);

  const hosts = useMemo(() => {
    const seen = new Set<string>();
    for (const a of data?.actions ?? []) seen.add(a.host);
    return Array.from(seen).sort();
  }, [data]);

  function resetFilters() {
    setSearch('');
    setRiskTier('');
    setSignal('');
    setStatus('');
    setHost('');
    setPage(0);
  }

  const total = data?.total ?? 0;
  const from = total === 0 ? 0 : page * PAGE_SIZE + 1;
  const to = Math.min(total, (page + 1) * PAGE_SIZE);

  return (
    <div>
      <div className="mb-4 flex items-center justify-between">
        <div>
          <h1 className="text-lg font-semibold text-gray-900">Alerts</h1>
          <p className="text-sm text-gray-500">Review and investigate detected security events</p>
        </div>
      </div>

      <div className="mb-4 flex flex-wrap items-center gap-2 rounded-lg border border-iron bg-white p-3">
        <input
          type="text"
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setPage(0);
          }}
          placeholder="Search by alert ID, host or entity"
          className="min-w-[220px] flex-1 rounded-md border border-iron px-3 py-1.5 text-sm"
        />
        <select
          value={riskTier}
          onChange={(e) => {
            setRiskTier(e.target.value);
            setPage(0);
          }}
          className="rounded-md border border-iron px-2 py-1.5 text-sm capitalize"
        >
          <option value="">All severities</option>
          {SEVERITY_OPTIONS.map((s) => (
            <option key={s} value={s} className="capitalize">
              {s}
            </option>
          ))}
        </select>
        <select
          value={signal}
          onChange={(e) => {
            setSignal(e.target.value);
            setPage(0);
          }}
          className="rounded-md border border-iron px-2 py-1.5 text-sm"
        >
          <option value="">All detection types</option>
          {SIGNAL_OPTIONS.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </select>
        <select
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(0);
          }}
          className="rounded-md border border-iron px-2 py-1.5 text-sm"
        >
          <option value="">All response states</option>
          {STATUS_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {s === 'pending_approval' ? 'Pending approval' : s === 'executed' ? 'Executed' : s === 'denied' ? 'Denied' : 'Reverted'}
            </option>
          ))}
        </select>
        <select
          value={host}
          onChange={(e) => {
            setHost(e.target.value);
            setPage(0);
          }}
          className="rounded-md border border-iron px-2 py-1.5 text-sm"
        >
          <option value="">All hosts</option>
          {hosts.map((h) => (
            <option key={h} value={h}>
              {h}
            </option>
          ))}
        </select>
        <button type="button" onClick={resetFilters} className="text-sm font-medium text-thunderbird">
          Reset
        </button>
      </div>

      {isLoading && <p className="text-sm text-gray-500">Loading…</p>}
      {error && <p className="text-sm text-thunderbird">{error.message}</p>}

      {data && (
        <div className="overflow-hidden rounded-lg border border-iron bg-white">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-iron bg-athens-gray text-xs font-medium uppercase text-gray-500">
              <tr>
                <th className="px-4 py-2">Severity</th>
                <th className="px-4 py-2">Alert ID</th>
                <th className="px-4 py-2">Detection type</th>
                <th className="px-4 py-2">Host</th>
                <th className="px-4 py-2">Process / activity</th>
                <th className="px-4 py-2">Timestamp</th>
                <th className="px-4 py-2">Response state</th>
                <th className="px-4 py-2">Action</th>
              </tr>
            </thead>
            <tbody>
              {data.actions.map((a) => (
                <tr key={a.action_id} className="border-b border-iron last:border-0 hover:bg-athens-gray/60">
                  <td className="px-4 py-2">
                    <SeverityBadge riskTier={a.trigger.risk_tier} />
                  </td>
                  <td className="px-4 py-2 font-mono text-xs text-gray-700">{a.action_id.slice(0, 10)}</td>
                  <td className="px-4 py-2 text-gray-700">{detectionTypeLabel(a.trigger)}</td>
                  <td className="px-4 py-2 text-gray-700">{a.host}</td>
                  <td className="px-4 py-2 text-gray-700">
                    {a.entity}
                    {a.trigger.process_id != null ? ` (PID ${a.trigger.process_id})` : ''}
                  </td>
                  <td className="px-4 py-2 text-xs text-gray-500">{new Date(a.created_at).toLocaleString()}</td>
                  <td className="px-4 py-2">
                    <StatusBadge status={a.status} />
                  </td>
                  <td className="px-4 py-2">
                    <button
                      type="button"
                      onClick={() => navigate(`/alerts/${a.action_id}/response`)}
                      className="rounded-md border border-iron bg-white px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-athens-gray"
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              ))}
              {data.actions.length === 0 && (
                <tr>
                  <td colSpan={8} className="px-4 py-6 text-center text-sm text-gray-500">
                    No alerts match these filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
          <div className="flex items-center justify-between border-t border-iron px-4 py-2 text-xs text-gray-500">
            <span>
              Showing {from}–{to} of {total}
            </span>
            <div className="flex gap-2">
              <button
                type="button"
                disabled={page === 0}
                onClick={() => setPage((p) => Math.max(0, p - 1))}
                className="rounded-md border border-iron px-2 py-1 font-medium text-gray-700 disabled:opacity-40"
              >
                Previous
              </button>
              <button
                type="button"
                disabled={to >= total}
                onClick={() => setPage((p) => p + 1)}
                className="rounded-md border border-iron px-2 py-1 font-medium text-gray-700 disabled:opacity-40"
              >
                Next
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
