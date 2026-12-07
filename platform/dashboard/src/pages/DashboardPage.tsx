// Task F1.2 - Dashboard screen, reskinned onto the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/pages/DashboardPage.jsx) per
// the project's own decision: visual design comes from the team's repo,
// data/architecture stays ours - every hook below is unchanged from the
// pre-port version (useDashboardSummary, useActions, useStorageHealth),
// only the JSX/classes changed.
//
// Honey Files/Systems Monitored KPI tiles (task B1.3/B1.4 follow-up) now
// read real data via GET /api/honeyfiles and GET /api/system/health -
// previously hardcoded "Not available yet" placeholders before those
// backends existed. "Systems Monitored" counts the real, named
// components GET /api/system/health actually checks (OpenSearch
// cluster, the M2 service, this API process, PathPredict and the live
// pipeline components) that are currently healthy, out of the total it
// knows about - not a count of physical hosts.
//
// Deliberately still NOT built: Honey-File Status card, Threat
// Intelligence Context table, Recent Response Activity timeline - see
// HoneyFilesPage/ThreatIntelligencePage/IntegrationsPage for the real,
// now-wired versions of that data; this page just doesn't have its own
// summary widgets for them yet.
//
// Host-down banner (2026-11-07) - real gap found live: a downed peer host
// produced no alarm anywhere on this dashboard, because nothing was
// polling host reachability at all. useHostHealth()/backend/
// host_health.py is the real fix; this banner only renders when it
// actually finds an unreachable host (never a fabricated "all clear").
// See HostsPage for the full per-host table and this check's one
// disclosed blind spot (airdr-detect/pve-node-1 going down can't
// self-report here).
import { useNavigate } from 'react-router-dom';

import { detectionTypeLabel, ProcessActivityCell, SeverityBadge, StatusBadge, Tag } from '../components/Badges';
import { PageHeader } from '../components/PageHeader';
import { StatCard } from '../components/StatCard';
import {
  useActions,
  useDashboardSummary,
  useHoneyFiles,
  useHostHealth,
  useStorageHealth,
  useSystemHealth,
} from '../lib/queries';

function honeyFilesKpi(data: ReturnType<typeof useHoneyFiles>['data']): string {
  if (!data) return '…';
  const total = data.honeyfiles.length;
  if (data.honeyfiles.every((h) => h.present === null)) return 'Unknown';
  const present = data.honeyfiles.filter((h) => h.present === true).length;
  return `${present}/${total}`;
}

// 2026-12-04: VirusTotal was retired on 2026-11-21 and its key is never
// configured, so the old 5-check list could never show more than 4/5. The
// tile now counts the same live components as the Integrations screen:
// the backend's pipeline components (detection pipeline, Kafka, M4, fast
// local watcher) plus OpenSearch, M2, this API and PathPredict.
const HEALTHY_COMPONENT_STATUS = new Set(['active', 'enabled', 'reachable']);

function systemsMonitoredKpi(data: ReturnType<typeof useSystemHealth>['data']): string {
  if (!data) return '…';
  const checks = [
    data.opensearch === 'green' || data.opensearch === 'yellow',
    data.airdr_m2_service === 'active',
    data.airdr_flask_service === 'active',
    data.pathpredict_wired,
    ...(data.components ?? []).map((c) => HEALTHY_COMPONENT_STATUS.has(c.status)),
  ];
  return `${checks.filter(Boolean).length}/${checks.length}`;
}

export function DashboardPage() {
  const navigate = useNavigate();
  const summary = useDashboardSummary();
  const feed = useActions({ limit: 5 });
  const honeyFiles = useHoneyFiles();
  const systemHealth = useSystemHealth();
  const hostHealth = useHostHealth();
  const unreachableHosts = (hostHealth.data?.hosts ?? []).filter((h) => h.status === 'unreachable');
  // "isolated" (backend/host_isolation.py) - confirmed deliberate lockdown
  // (e.g. Track B pre-detonation isolation), not a down host - informational
  // only, deliberately rendered separately from the critical banner above so
  // a planned multi-day isolation window never reads as an active incident.
  const isolatedHosts = (hostHealth.data?.hosts ?? []).filter((h) => h.status === 'isolated');

  return (
    <section className="screen">
      <PageHeader title="Dashboard" sub="Monitoring active" />

      {unreachableHosts.length > 0 && (
        <div
          className="card"
          style={{ marginBottom: 22, borderColor: 'var(--primary-red)', background: 'var(--primary-red-light)' }}
          role="alert"
        >
          <div className="pad" style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <Tag tone="crit" icon="alert">
              Host down
            </Tag>
            <span style={{ color: 'var(--primary-red)' }}>
              {unreachableHosts.map((h) => h.label).join(', ')} unreachable - monitoring coverage is degraded.
            </span>
            <button type="button" className="link" style={{ marginLeft: 'auto' }} onClick={() => navigate('/hosts')}>
              View hosts
            </button>
          </div>
        </div>
      )}

      {isolatedHosts.length > 0 && (
        <div
          className="card"
          style={{ marginBottom: 22, borderColor: 'var(--warning)', background: 'var(--surface)' }}
          role="status"
        >
          <div className="pad" style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
            <Tag tone="med" icon="alert">
              Isolated
            </Tag>
            <span style={{ color: 'var(--warning)' }}>
              {isolatedHosts.map((h) => h.label).join(', ')} deliberately locked down (confirmed via
              Proxmox - not a down host) - monitoring coverage is reduced while isolated.
            </span>
            <button type="button" className="link" style={{ marginLeft: 'auto' }} onClick={() => navigate('/hosts')}>
              View hosts
            </button>
          </div>
        </div>
      )}

      <div className="grid" style={{ marginBottom: 22 }}>
        <StatCard
          label="Active Alerts"
          value={summary.isLoading ? '…' : summary.data?.active_alerts_count}
          // Matches backend/app.py's own active_alerts_count definition
          // exactly - status=="pending_approval", across every tier.
          onClick={() => navigate('/alerts?status=pending_approval')}
        />
        <StatCard
          label="Critical Alerts"
          value={summary.isLoading ? '…' : summary.data?.critical_alerts_count}
          crit
          // Matches critical_alerts_count exactly - risk_tier=="critical",
          // regardless of status.
          onClick={() => navigate('/alerts?risk_tier=critical')}
        />
        <StatCard
          label="Honey Files"
          value={honeyFiles.isLoading ? '…' : honeyFilesKpi(honeyFiles.data)}
          muted
          onClick={() => navigate('/honey-files')}
        />
        <StatCard
          label="Systems Monitored"
          value={systemHealth.isLoading ? '…' : systemsMonitoredKpi(systemHealth.data)}
          muted
          onClick={() => navigate('/integrations')}
        />
      </div>

      {summary.error && <p className="mb-4" style={{ color: 'var(--primary-red)', fontSize: 14 }}>{summary.error.message}</p>}

      <div className="card">
        <h3 className="rule">
          Live Alert Feed
          <span>
            <button type="button" className="link" onClick={() => navigate('/alerts')}>
              View all
            </button>
          </span>
        </h3>
        {feed.isLoading && <div className="pad mut">Loading…</div>}
        {feed.error && <div className="pad" style={{ color: 'var(--primary-red)' }}>{feed.error.message}</div>}
        {feed.data && (
          <div className="tw">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Detection</th>
                  <th>Timestamp</th>
                  <th>Host</th>
                  <th>Process / activity</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {feed.data.actions.map((a) => (
                  <tr key={a.action_id} className="row" onClick={() => navigate(`/alerts/${a.action_id}/response`)}>
                    <td>
                      <SeverityBadge riskTier={a.trigger.risk_tier} />
                    </td>
                    <td>
                      {detectionTypeLabel(a.trigger)}
                      <span className="sub">{a.action_id.slice(0, 10)}</span>
                    </td>
                    <td className="mono">{new Date(a.created_at).toLocaleString()}</td>
                    <td>{a.host}</td>
                    <td>
                      <ProcessActivityCell action={a} />
                    </td>
                    <td>
                      <StatusBadge status={a.status} />
                    </td>
                  </tr>
                ))}
                {feed.data.actions.length === 0 && (
                  <tr>
                    <td colSpan={6} className="mut" style={{ textAlign: 'center' }}>
                      No alerts yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div style={{ marginTop: 22 }}>
        <StorageHealthCard />
      </div>
    </section>
  );
}

// SDD §9.3's own "Dashboard health panel shows OpenSearch storage status"
// requirement - real gap found during the capacity/load test, 2026-10-22
// (planning/capacity-load-test-spec.md). status="unknown" (the real
// backend's own degraded-mode response when STORAGE_HEALTH_OPENSEARCH_*
// isn't configured) renders as "not configured yet," never a fabricated
// 0% - same discipline as the "Not available yet" KPI tiles above.
const STORAGE_STATUS_TONE: Record<string, 'ok' | 'high' | 'crit' | 'gr'> = {
  ok: 'ok',
  warning: 'high',
  critical: 'crit',
  unknown: 'gr',
};

const STORAGE_STATUS_LABEL: Record<string, string> = {
  ok: 'OK',
  warning: 'Warning',
  critical: 'Critical',
  unknown: 'Not available',
};

function StorageHealthCard() {
  const health = useStorageHealth();
  const data = health.data;
  const status = data?.status ?? 'unknown';
  const tone = STORAGE_STATUS_TONE[status] ?? 'gr';

  return (
    <div className="card">
      <h3>
        Storage Health
        <span className={`tag ${tone}`} style={{ marginLeft: 'auto' }}>
          {STORAGE_STATUS_LABEL[status]}
        </span>
      </h3>
      <div className="pad">
        {health.isLoading && <p className="mut">Loading…</p>}
        {health.error && <p style={{ color: 'var(--primary-red)' }}>{health.error.message}</p>}

        {data && status !== 'unknown' && data.percent_used !== null && (
          <>
            <div
              style={{
                height: 10,
                borderRadius: 9,
                background: 'var(--surface-secondary)',
                overflow: 'hidden',
                marginBottom: 8,
              }}
            >
              <div
                style={{
                  height: '100%',
                  borderRadius: 9,
                  background: 'var(--primary-red)',
                  width: `${Math.min(100, data.percent_used * 100)}%`,
                }}
              />
            </div>
            <p className="mut" style={{ fontSize: 13 }}>
              {(data.used_bytes! / 1024 ** 3).toFixed(2)} GB of {(data.target_bytes / 1024 ** 3).toFixed(0)} GB used (
              {(data.percent_used * 100).toFixed(1)}%)
            </p>
          </>
        )}

        {data && status === 'unknown' && <p className="mut">Storage monitoring not configured yet</p>}
      </div>
    </div>
  );
}
