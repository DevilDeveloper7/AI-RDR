// Task F1.3 - Response Actions screen, reached from an Alerts row's
// "Investigate" button (not a nav item - confirmed via the real Figma
// drill-down, node 25:12195, image-exported since the structured-data
// API was 429-rate-limited at build time).
//
// Deliberate simplification (planning/dashboard-implementation-task-
// breakdown.md's "Open decisions" already settled this, not re-litigated
// here): the design shows a 3-stage Freeze -> Verify -> Kill/Isolate
// workflow with a free-form "Override automatic response" reason field.
// ARM's real model is coarser - approve/deny(+reason)/undo, no
// intermediate staged states - so this screen maps the design's own
// visual language (an alert-summary card, a safety-gated override
// action with a required reason) onto those 3 real actions instead of
// inventing backend-shaped states the API can't actually represent.
//
// The design's free-text "Reason (required)" field becomes this
// project's own real denial_reason vocabulary (false_positive/
// wrong_playbook/other+free text) - the SDD's deliberate distinction
// between "the detection was wrong" and "right detection, wrong
// playbook" (task "human-feedback training loop") matters for the
// training-data pipeline already built on top of it, so Deny asks for a
// reason explicitly rather than firing a bare deny.
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import { SeverityBadge, StatusBadge } from '../components/Badges';
import { useAction, useApproveAction, useDenyAction, useUndoAction } from '../lib/queries';

const DENIAL_REASONS = [
  { value: 'false_positive', label: 'False positive - the detection itself was wrong' },
  { value: 'wrong_playbook', label: 'Detection was correct - wrong response/playbook' },
  { value: 'other', label: 'Other (explain below)' },
] as const;

export function ResponsePage() {
  const { actionId } = useParams<{ actionId: string }>();
  const navigate = useNavigate();
  const { data: action, isLoading, error } = useAction(actionId);

  const approve = useApproveAction();
  const deny = useDenyAction();
  const undo = useUndoAction();

  const [denialReason, setDenialReason] = useState<string>('false_positive');
  const [denialNote, setDenialNote] = useState('');
  const [confirmChecked, setConfirmChecked] = useState(false);
  const [showDenyForm, setShowDenyForm] = useState(false);

  if (isLoading) return <p className="text-sm text-gray-500">Loading…</p>;
  if (error) return <p className="text-sm text-thunderbird">{error.message}</p>;
  if (!action) return <p className="text-sm text-gray-500">Alert not found.</p>;

  const reasonToSend = denialReason === 'other' && denialNote ? denialNote : denialReason;

  return (
    <div>
      <button
        type="button"
        onClick={() => navigate('/alerts')}
        className="mb-2 text-sm text-gray-500 hover:text-gray-800"
      >
        ← Alert {action.action_id.slice(0, 10)}
      </button>
      <h1 className="mb-1 text-lg font-semibold text-gray-900">Response Actions</h1>
      <p className="mb-4 text-sm text-gray-500">Approve, deny, or undo the automatic response</p>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-iron bg-white">
          <div className="border-b border-iron px-4 py-3 font-medium text-gray-900">Alert summary</div>
          <dl className="space-y-2 px-4 py-3 text-sm">
            <Row label="Alert">
              <span className="font-mono text-xs">{action.action_id}</span>
            </Row>
            <Row label="Severity">
              <SeverityBadge riskTier={action.trigger.risk_tier} />
            </Row>
            <Row label="Host">{action.host}</Row>
            <Row label="Process">
              {action.entity}
              {action.trigger.process_id != null ? ` (PID ${action.trigger.process_id})` : ''}
            </Row>
            <Row label="Playbook">{action.playbook_name}</Row>
            <Row label="Current state">
              <StatusBadge status={action.status} />
            </Row>
            {action.human_decision && (
              <Row label="Analyst decision">
                {action.human_decision}
                {action.denial_reason ? ` · ${action.denial_reason}` : ''}
              </Row>
            )}
          </dl>
        </div>

        <div className="space-y-4">
          {action.status === 'pending_approval' && (
            <>
              <div className="rounded-lg border border-iron bg-white p-4">
                <h2 className="mb-1 font-medium text-gray-900">Approve</h2>
                <p className="mb-3 text-sm text-gray-500">
                  Confirms the automatic response ({action.playbook_name}) should proceed.
                </p>
                <button
                  type="button"
                  disabled={approve.isPending}
                  onClick={() => approve.mutate(action.action_id)}
                  className="rounded-md bg-thunderbird px-4 py-2 text-sm font-medium text-white disabled:opacity-50"
                >
                  {approve.isPending ? 'Approving…' : 'Approve response'}
                </button>
                {approve.isError && <p className="mt-2 text-xs text-thunderbird">{approve.error.message}</p>}
              </div>

              <div className="rounded-lg border border-red-200 bg-red-50/40 p-4">
                <h2 className="mb-1 font-medium text-gray-900">Deny</h2>
                {!showDenyForm ? (
                  <button
                    type="button"
                    onClick={() => setShowDenyForm(true)}
                    className="rounded-md border border-iron bg-white px-4 py-2 text-sm font-medium text-gray-700"
                  >
                    Deny response…
                  </button>
                ) : (
                  <div className="space-y-3">
                    <p className="text-sm text-gray-500">Why is this being denied?</p>
                    {DENIAL_REASONS.map((r) => (
                      <label key={r.value} className="flex items-start gap-2 text-sm">
                        <input
                          type="radio"
                          name="denial_reason"
                          value={r.value}
                          checked={denialReason === r.value}
                          onChange={() => setDenialReason(r.value)}
                          className="mt-0.5"
                        />
                        {r.label}
                      </label>
                    ))}
                    {denialReason === 'other' && (
                      <textarea
                        value={denialNote}
                        onChange={(e) => setDenialNote(e.target.value)}
                        placeholder="e.g. Scheduled backup job, verified with host owner"
                        className="w-full rounded-md border border-iron px-3 py-2 text-sm"
                        rows={2}
                      />
                    )}
                    <label className="flex items-center gap-2 text-sm text-gray-700">
                      <input type="checkbox" checked={confirmChecked} onChange={(e) => setConfirmChecked(e.target.checked)} />
                      I confirm I am authorised to deny this response.
                    </label>
                    <button
                      type="button"
                      disabled={!confirmChecked || deny.isPending}
                      onClick={() => deny.mutate({ actionId: action.action_id, denialReason: reasonToSend })}
                      className="rounded-md border border-thunderbird px-4 py-2 text-sm font-medium text-thunderbird disabled:opacity-40"
                    >
                      {deny.isPending ? 'Denying…' : 'Confirm deny'}
                    </button>
                    {deny.isError && <p className="text-xs text-thunderbird">{deny.error.message}</p>}
                  </div>
                )}
              </div>
            </>
          )}

          {action.status === 'executed' && (
            <div className="rounded-lg border border-iron bg-white p-4">
              <h2 className="mb-1 font-medium text-gray-900">Undo</h2>
              <p className="mb-3 text-sm text-gray-500">
                Reverses the reversible parts of this response (results above list which actions were
                actually reversible).
              </p>
              <button
                type="button"
                disabled={undo.isPending}
                onClick={() => undo.mutate(action.action_id)}
                className="rounded-md border border-iron bg-white px-4 py-2 text-sm font-medium text-gray-700 disabled:opacity-50"
              >
                {undo.isPending ? 'Reverting…' : 'Undo response'}
              </button>
              {undo.isError && <p className="mt-2 text-xs text-thunderbird">{undo.error.message}</p>}
            </div>
          )}

          {(action.status === 'denied' || action.status === 'undone') && (
            <div className="rounded-lg border border-iron bg-white p-4 text-sm text-gray-500">
              This alert is already resolved ({action.status === 'denied' ? 'denied' : 'undone'}) - no further
              action available.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[140px_1fr] gap-2">
      <dt className="text-gray-500">{label}</dt>
      <dd className="text-gray-900">{children}</dd>
    </div>
  );
}
