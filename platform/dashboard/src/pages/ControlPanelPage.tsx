// System Control Panel (Administrator) - task-breakdown.md S5.7, flagged
// there as "not covered by the demo at all" and safety-critical.
//
// Scoping decision, disclosed here (not re-derived elsewhere): the SDD's
// "allow-list management" and "users/roles" page ideas imply live CRUD
// editing. That conflicts with an already-deliberate decision elsewhere
// in this codebase - backend/auth.py's UserStore ABC has no put()/
// create() "deliberately... dynamic user management is explicitly out
// of scope", and critical_assets.yml/the safety constants below follow
// the exact same "provisioned once via a real deploy, not live-edited"
// model. Live-editing containment-relevant thresholds or the allow-list
// from this page, without the same review rigor the
// allow_single_signal_containment flag got (MR !87), would be a real
// safety regression, not a UI nicety. So: Allow-list, Safety Config, and
// Users & Roles below are READ-ONLY, each one saying plainly where it's
// actually managed. Only Pending Approvals is live/actionable - and that
// reuses the exact same approve/deny machinery ResponsePage already has
// (GET /api/actions?status=pending_approval + the existing approve/deny
// endpoints), not a second implementation.
import { useState } from 'react';
import { useNavigate } from 'react-router-dom';

import { StatusBadge } from '../components/Badges';
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { useActions, useAdminAllowList, useAdminConfig, useAdminUsers } from '../lib/queries';

type Tab = 'approvals' | 'allow-list' | 'config' | 'users';

const TABS: Array<{ id: Tab; label: string }> = [
  { id: 'approvals', label: 'Pending Approvals' },
  { id: 'allow-list', label: 'Allow-list' },
  { id: 'config', label: 'Risk-tier / Safety Config' },
  { id: 'users', label: 'Users & Roles' },
];

function ManagedElsewhereNote({ children }: { children: React.ReactNode }) {
  return (
    <p className="mut" style={{ fontSize: 13, marginTop: 8 }}>
      {children} Read-only here by design - see this page's own note on why live editing
      safety-relevant configuration isn't done from the dashboard.
    </p>
  );
}

function PendingApprovalsTab() {
  const navigate = useNavigate();
  const { data, isLoading, isError } = useActions({ status: 'pending_approval', limit: 100 });

  if (isLoading || isError || !data) {
    return <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />;
  }

  return (
    <div className="card">
      <h3 className="rule">Pending Approvals</h3>
      {data.actions.length === 0 ? (
        <p className="mut">Nothing is waiting on a decision right now.</p>
      ) : (
        <div className="tw">
          <table>
            <thead>
              <tr>
                <th>Action</th>
                <th>Playbook</th>
                <th>Host</th>
                <th>Created</th>
                <th>Status</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {data.actions.map((a) => (
                <tr key={a.action_id} className="row" onClick={() => navigate(`/alerts/${a.action_id}/response`)}>
                  <td className="mono">{a.action_id.slice(0, 10)}</td>
                  <td>{a.playbook_name}</td>
                  <td>{a.host}</td>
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
                      Review
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function AllowListTab() {
  const { data, isLoading, isError } = useAdminAllowList();

  if (isLoading || isError || !data) {
    return <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />;
  }

  return (
    <div className="card">
      <h3 className="rule">Allow-list</h3>
      {data.hosts.length === 0 ? (
        <p className="mut">No hosts are configured in the allow-list.</p>
      ) : (
        <ul>
          {data.hosts.map((h) => (
            <li key={h} className="mono">
              {h}
            </li>
          ))}
        </ul>
      )}
      <ManagedElsewhereNote>Managed via Ansible - see backend/critical_assets.yml.</ManagedElsewhereNote>
    </div>
  );
}

function ConfigTab() {
  const { data, isLoading, isError } = useAdminConfig();

  if (isLoading || isError || !data) {
    return <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />;
  }

  return (
    <div className="card">
      <h3 className="rule">Risk-tier / Safety Config</h3>
      <div className="tw">
        <table>
          <tbody>
            <tr>
              <td>ML anomaly threshold</td>
              <td className="mono">{data.ml_anomaly_threshold}</td>
            </tr>
            <tr>
              <td>Single-signal (honey-file-only) containment allowed</td>
              <td className="mono">{data.allow_single_signal_containment ? 'true' : 'false'}</td>
            </tr>
            <tr>
              <td>Honey-file correlation window (seconds)</td>
              <td className="mono">{data.honeyfile_correlation_window_seconds}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <ManagedElsewhereNote>
        Managed at deploy time - see backend/risk_fusion.py (DEFAULT_THRESHOLD,
        DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS) and backend/arm.py's ARM constructor
        (allow_single_signal_containment).
      </ManagedElsewhereNote>
    </div>
  );
}

function UsersTab() {
  const { data, isLoading, isError } = useAdminUsers();

  if (isLoading || isError || !data) {
    return <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />;
  }

  return (
    <div className="card">
      <h3 className="rule">Users & Roles</h3>
      <div className="tw">
        <table>
          <thead>
            <tr>
              <th>Username</th>
              <th>Role</th>
            </tr>
          </thead>
          <tbody>
            {data.users.map((u) => (
              <tr key={u.username}>
                <td className="mono">{u.username}</td>
                <td className="capitalize">{u.role}</td>
              </tr>
            ))}
            {data.users.length === 0 && (
              <tr>
                <td colSpan={2} className="mut" style={{ textAlign: 'center' }}>
                  No users are configured.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <ManagedElsewhereNote>Managed via Ansible - see backend/users.yml.</ManagedElsewhereNote>
    </div>
  );
}

export function ControlPanelPage() {
  const [tab, setTab] = useState<Tab>('approvals');

  return (
    <section className="screen">
      <PageHeader title="System Control Panel" sub="Administrator only" />
      <div className="tabbar">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            className={tab === t.id ? 'tab active' : 'tab'}
            onClick={() => setTab(t.id)}
          >
            {t.label}
          </button>
        ))}
      </div>
      {tab === 'approvals' && <PendingApprovalsTab />}
      {tab === 'allow-list' && <AllowListTab />}
      {tab === 'config' && <ConfigTab />}
      {tab === 'users' && <UsersTab />}
    </section>
  );
}
