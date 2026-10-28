// Task F1.1 - Alerts screen, reskinned onto the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/pages/AlertsPage.jsx +
// components/FilterBar.jsx/AlertTable.jsx/Pagination.jsx) per the
// project's own decision: visual design from the team's repo, data/
// architecture stays ours. All state/hook logic below (search/filters/
// pagination via useActions) is unchanged from the pre-port version -
// only the JSX/classes changed.
//
// "Detection type" and "Response state" dropdowns are client-side-
// computed option lists (signal/status), not server-enumerated - the
// real backend has no "list distinct values" endpoint, and the small,
// fixed vocabularies (2 signal values this UI cares about, 4 statuses)
// don't need one.
import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { detectionTypeLabel, SeverityBadge, StatusBadge } from '../components/Badges';
import { PageHeader } from '../components/PageHeader';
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
const STATUS_LABEL: Record<ActionStatus, string> = {
  pending_approval: 'Pending approval',
  executed: 'Executed',
  denied: 'Denied',
  undone: 'Reverted',
};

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
    <section className="screen">
      <PageHeader title="Alerts" sub="Review and investigate detected security events" />

      <div className="card" style={{ marginBottom: 22 }}>
        <div className="filters">
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            placeholder="Search by alert ID, host or entity"
          />
          <select
            className="pill"
            value={riskTier}
            onChange={(e) => {
              setRiskTier(e.target.value);
              setPage(0);
            }}
          >
            <option value="">All severities</option>
            {SEVERITY_OPTIONS.map((s) => (
              <option key={s} value={s} className="capitalize">
                {s}
              </option>
            ))}
          </select>
          <select
            className="pill"
            value={signal}
            onChange={(e) => {
              setSignal(e.target.value);
              setPage(0);
            }}
          >
            <option value="">All detection types</option>
            {SIGNAL_OPTIONS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
          <select
            className="pill"
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(0);
            }}
          >
            <option value="">All response states</option>
            {STATUS_OPTIONS.map((s) => (
              <option key={s} value={s}>
                {STATUS_LABEL[s]}
              </option>
            ))}
          </select>
          <select
            className="pill"
            value={host}
            onChange={(e) => {
              setHost(e.target.value);
              setPage(0);
            }}
          >
            <option value="">All hosts</option>
            {hosts.map((h) => (
              <option key={h} value={h}>
                {h}
              </option>
            ))}
          </select>
          <button type="button" onClick={resetFilters} className="link">
            Reset
          </button>
        </div>

        {isLoading && <div className="pad mut">Loading…</div>}
        {error && <div className="pad" style={{ color: 'var(--primary-red)' }}>{error.message}</div>}

        {data && (
          <>
            <div className="tw">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Alert ID</th>
                    <th>Detection type</th>
                    <th>Host</th>
                    <th>Process / activity</th>
                    <th>Timestamp</th>
                    <th>Response state</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {data.actions.map((a) => (
                    <tr key={a.action_id} className="row" onClick={() => navigate(`/alerts/${a.action_id}/response`)}>
                      <td>
                        <SeverityBadge riskTier={a.trigger.risk_tier} />
                      </td>
                      <td className="mono">{a.action_id.slice(0, 10)}</td>
                      <td>{detectionTypeLabel(a.trigger)}</td>
                      <td>{a.host}</td>
                      <td>
                        {a.entity}
                        {a.trigger.process_id != null ? ` (PID ${a.trigger.process_id})` : ''}
                      </td>
                      <td className="mono">{new Date(a.created_at).toLocaleString()}</td>
                      <td>
                        <StatusBadge status={a.status} />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn sm"
                          onClick={(e) => {
                            e.stopPropagation();
                            navigate(`/alerts/${a.action_id}/response`);
                          }}
                        >
                          Investigate
                        </button>
                      </td>
                    </tr>
                  ))}
                  {data.actions.length === 0 && (
                    <tr>
                      <td colSpan={8} className="mut" style={{ textAlign: 'center' }}>
                        No alerts match these filters.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
            <div className="pg">
              <span>
                Showing {from}–{to} of {total}
              </span>
              <div className="acts">
                <button
                  type="button"
                  className="btn"
                  disabled={page === 0}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                >
                  Previous
                </button>
                <button type="button" className="btn" disabled={to >= total} onClick={() => setPage((p) => p + 1)}>
                  Next
                </button>
              </div>
            </div>
          </>
        )}
      </div>
    </section>
  );
}
