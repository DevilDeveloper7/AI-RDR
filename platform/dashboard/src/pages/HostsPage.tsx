// New screen (2026-11-07) - real gap found live: when a node goes down,
// nothing anywhere on this dashboard raised an alarm. backend/
// host_health.py is the real backend support - a TCP-reachability probe
// per known airdr-*/Proxmox host, same "never fabricate status" discipline
// as IntegrationsPage's own system-health screen, reskinned onto the
// identical card/table shape so this reads as one family of screens, not
// a bolted-on extra.
//
// ARM-isolation priority banner (2026-11-16) - real gap found live: ARM's
// own isolate_host action deliberately keeps SSH open (the "quarantine
// bridge" - see backend/host_controller.py), so an ARM-isolated host still
// reports plain "reachable" above with zero indication anywhere that ARM
// has it locked down. arm_isolation_action_id (independent of `status`)
// is the real signal for that - see host_health.py's own
// _find_active_arm_isolation() docstring. Deliberately separate from, and
// NOT a release control for, the Proxmox-policy "isolated" status above
// (Track B's hypervisor-level firewall) - that lockdown has no ARM
// action_id to release via undo() at all, and stays a manual/Ansible-
// driven release, not a dashboard button (a real blast-radius decision,
// not an oversight - see the backend's own module docstring).
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { Tag } from '../components/Badges';
import { useHostHealth, useUndoAction } from '../lib/queries';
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

// One banner per host with an active ARM isolate_host action - deliberately
// above (and visually distinct from) the Infrastructure table below, since
// this is the one thing on this screen that calls for an explicit human
// decision (release or leave contained), not just a status to glance at.
function ArmIsolationBanner({ host }: { host: HostHealthEntry }) {
  const undo = useUndoAction();
  const actionId = host.arm_isolation_action_id;
  if (!actionId) return null;

  return (
    <div
      className="card"
      style={{
        marginBottom: 22,
        background: 'var(--danger-surface)',
        borderColor: 'var(--danger-border)',
      }}
    >
      <div className="pad" style={{ display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap' }}>
        <Tag tone="high">Isolated by response action</Tag>
        <div style={{ flex: '1 1 320px' }}>
          <strong>{host.label}</strong> is reachable, but ARM has an active <code>isolate_host</code> response
          in effect against it (action <span className="mono">{actionId.slice(0, 10)}</span>). Review the case
          before releasing - this does not expire on its own.
        </div>
        <button type="button" className="btn p" disabled={undo.isPending} onClick={() => undo.mutate(actionId)}>
          {undo.isPending ? 'Releasing…' : 'Release'}
        </button>
      </div>
      {undo.isError && (
        <div className="pad" style={{ paddingTop: 0, color: 'var(--primary-red)', fontSize: 13 }}>
          {undo.error.message}
        </div>
      )}
    </div>
  );
}

export function HostsPage() {
  const { data, isLoading, isError } = useHostHealth();
  const isolatedHosts = data?.hosts.filter((h) => h.arm_isolation_action_id) ?? [];

  return (
    <section className="screen">
      <PageHeader
        title="Hosts"
        sub="The AI-RDR lab: what runs where, and whether each host answers right now (a TCP probe, not a fabricated status)"
      />
      {isLoading || isError || !data ? (
        <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />
      ) : (
        <>
          {isolatedHosts.map((h) => (
            <ArmIsolationBanner key={h.id} host={h} />
          ))}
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
              <br />
              <strong>"Isolated by response action"</strong> (the banner above, when present) is a
              separate signal: ARM's own <code>isolate_host</code> response deliberately keeps SSH
              open, so that host still reports <strong>reachable</strong> here - the banner is the
              only place this shows. Release there reverses ARM's own action via the same undo path
              as the Response screen; it has no effect on, and is never shown for, a
              Proxmox-policy-driven <strong>isolated</strong> status above - that lockdown is
              released manually/via Ansible, not from this dashboard.
            </div>
          </div>
        </>
      )}
    </section>
  );
}
