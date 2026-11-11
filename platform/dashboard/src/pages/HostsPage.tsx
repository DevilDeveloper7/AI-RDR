// New screen (2026-11-07) - real gap found live: when a node goes down,
// nothing anywhere on this dashboard raised an alarm. backend/
// host_health.py is the real backend support - a TCP-reachability probe
// per known airdr-*/Proxmox host, same "never fabricate status" discipline
// as IntegrationsPage's own system-health screen, reskinned onto the
// identical card/table shape so this reads as one family of screens, not
// a bolted-on extra.
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { Tag } from '../components/Badges';
import { useHostHealth } from '../lib/queries';
import type { HostHealthEntry } from '../lib/types';

type Tone = 'crit' | 'high' | 'med' | 'ok' | 'info' | 'gr';

function toneForStatus(status: HostHealthEntry['status']): Tone {
  if (status === 'reachable') return 'ok';
  if (status === 'unreachable') return 'crit';
  if (status === 'isolated') return 'med'; // deliberate, confirmed - not an alarm
  return 'gr'; // "unknown"
}

function kindLabel(kind: HostHealthEntry['kind']): string {
  return kind === 'proxmox-node' ? 'Proxmox node' : 'VM';
}

export function HostsPage() {
  const { data, isLoading, isError } = useHostHealth();

  return (
    <section className="screen">
      <PageHeader
        title="Hosts"
        sub="Real reachability per known host - a TCP probe, not a fabricated status"
      />
      {isLoading || isError || !data ? (
        <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />
      ) : (
        <>
          <div className="card">
            <h3 className="rule">Infrastructure</h3>
            <div className="tw">
              <table>
                <thead>
                  <tr>
                    <th>Host</th>
                    <th>Kind</th>
                    <th>Role</th>
                    <th>Checked via</th>
                    <th>Latency</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {data.hosts.map((h) => (
                    <tr key={h.id}>
                      <td>
                        {h.label}
                        <span className="sub">{h.ip}</span>
                      </td>
                      <td>{kindLabel(h.kind)}</td>
                      <td>{h.role}</td>
                      <td>
                        <span className="sub">{h.checked_via}</span>
                      </td>
                      <td>{h.latency_ms != null ? `${h.latency_ms} ms` : '—'}</td>
                      <td>
                        <Tag tone={toneForStatus(h.status)}>{h.status}</Tag>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          <div className="card">
            <div className="pad mut">
              Reachability only - a host can answer this probe and still be degraded in other
              ways. This also can't detect <strong>airdr-detect</strong> (or the <strong>pve-node-1</strong>{' '}
              node hosting it) going down: a dashboard served by the thing that went down can't
              self-report that. That case needs an external watcher outside this process, not a
              panel here.
              <br />
              <strong>Isolated</strong> means the reachability probe failed, but the backend
              positively confirmed against the Proxmox API (VM running + an active default-deny
              firewall) that the host is deliberately locked down - e.g. Track B's pre-detonation
              isolation - not actually down. Only shown when both facts are confirmed; otherwise
              a failed probe still reports as <strong>unreachable</strong>, same as before.
            </div>
          </div>
        </>
      )}
    </section>
  );
}
