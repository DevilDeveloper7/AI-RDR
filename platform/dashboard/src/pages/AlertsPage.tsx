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
import { useNavigate, useSearchParams } from 'react-router-dom';

import { detectionTypeLabel, ProcessActivityCell, ResponseStateBadge, SeverityBadge } from '../components/Badges';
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
const STATUS_OPTIONS: ActionStatus[] = ['pending_approval', 'executed', 'denied', 'undone', 'logged'];
// 'logged' added 2026-11-19 (real gap found live) - mirrors the
// identical fix in components/Badges.tsx's own STATUS_LABELS; without
// it, a low-risk "logged" record couldn't even be filtered by Response
// state here on top of rendering blank in the table itself.
const STATUS_LABEL: Record<ActionStatus, string> = {
  pending_approval: 'Pending approval',
  executed: 'Executed',
  denied: 'Denied',
  undone: 'Reverted',
  logged: 'Logged (monitoring only)',
};

export function AlertsPage() {
  const navigate = useNavigate();
  // Dashboard KPI tiles deep-link here with a pre-applied filter (e.g.
  // /alerts?risk_tier=critical for the Critical Alerts tile, matching
  // backend/app.py's own critical_alerts_count definition exactly -
  // risk_tier=="critical" regardless of status; /alerts?status=
  // pending_approval for Active Alerts, matching active_alerts_count's
  // own status=="pending_approval" definition). Read once, on mount,
  // as the filter state's initial value, validated against this page's
  // own real option vocabularies (never trust an arbitrary query string
  // value) - not kept in sync afterward, so the user's own subsequent
  // filter changes behave exactly like today (plain client state), this
  // just seeds it from the real KPI the user clicked.
  const [searchParams] = useSearchParams();
  const initialRiskTier = searchParams.get('risk_tier');
  const initialStatus = searchParams.get('status');
  const [search, setSearch] = useState('');
  const [riskTier, setRiskTier] = useState(
    initialRiskTier && (SEVERITY_OPTIONS as readonly string[]).includes(initialRiskTier) ? initialRiskTier : ''
  );
  const [signal, setSignal] = useState('');
  const [status, setStatus] = useState(
    initialStatus && (STATUS_OPTIONS as readonly string[]).includes(initialStatus) ? initialStatus : ''
  );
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
            aria-label="Severity"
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
            aria-label="Detection type"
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
            aria-label="Response state"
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
            aria-label="Host"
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
                    <th>Detection ID</th>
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
                      {/* Real gap found live, 2026-11-15: this table had
                          no way to match an alert's severity back to the
                          specific detection/score on the Live Event
                          Stream page - detection_id is the join key for
                          both (see ResponsePage.tsx's own "Detection"
                          field and liveEventStream.ts's own "[detection
                          ...]" row suffix). Read from ml_detection
                          directly, not the flat trigger.detection_id -
                          both carry the same value, but this is the one
                          that was already correct even before a separate
                          real bug (_arm_payload() dropping the flat
                          field) got fixed. Absent for a honey-file-only
                          trigger with no ml_detection at all, same
                          condition as everywhere else this field is
                          shown. Clicking jumps straight to that exact
                          scoring-window row on the Live Event Stream
                          page (liveEventStream.ts's own matching
                          detectionId) rather than just the page -
                          navigates with the FULL id, never the truncated
                          display text, so the match on the other end is
                          exact. stopPropagation so it doesn't also fire
                          the row's own navigate-to-response-page click. */}
                      <td className="mono">
                        {a.trigger.ml_detection?.detection_id ? (
                          <button
                            type="button"
                            className="link"
                            onClick={(e) => {
                              e.stopPropagation();
                              navigate(`/event-stream?detection=${a.trigger.ml_detection!.detection_id}`);
                            }}
                          >
                            {a.trigger.ml_detection.detection_id.slice(0, 10)}
                          </button>
                        ) : (
                          <span className="mut">—</span>
                        )}
                      </td>
                      <td>{detectionTypeLabel(a.trigger)}</td>
                      <td>{a.host}</td>
                      <td>
                        <ProcessActivityCell action={a} />
                      </td>
                      <td className="mono">{new Date(a.created_at).toLocaleString()}</td>
                      <td>
                        <ResponseStateBadge action={a} />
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
