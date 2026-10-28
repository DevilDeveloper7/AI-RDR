// Task F1.3 - Response Actions screen, reskinned onto the team's M6
// design (DevilDeveloper7/AI-RDR, m6/frontend/src/pages/ActionPage.jsx +
// AlertDetailPage.jsx) per the project's own decision: visual design from
// the team's repo, data/architecture stays ours. The approve/deny/undo
// hook logic below is byte-for-byte unchanged from the pre-port version.
//
// Deliberate simplification (planning/dashboard-implementation-task-
// breakdown.md's "Open decisions" already settled this, not re-litigated
// here): the team's design (like the earlier Figma pass) shows a 3-stage
// Freeze -> Verify -> Kill/Isolate workflow with a free-form "Override
// automatic response" reason field. ARM's real model is coarser -
// approve/deny(+reason)/undo, no intermediate staged states - so this
// screen maps the design's own visual language (an alert-summary card, a
// safety-gated override action with a required reason) onto those 3 real
// actions instead of inventing backend-shaped states the API can't
// actually represent.
//
// Evidence section: the team's design (and the earlier Figma "SHAP
// Explanation"/"Alert Details" passes) invents feature names
// (write_rate, syscall_frequency, FIM: N files…) that don't match this
// project's real 8-column feature vector - see
// planning/dashboard-vs-backend-gap.md's "SHAP Explanation"/"Alert
// Details" sections. This renders the REAL feature vector
// (trigger.ml_detection, added by backend/ml_scoring.py's
// score_windows()) under its real field names instead, and is honest
// when it's absent (a honey-file-triggered alert has no ML scoring at
// all) rather than fabricating one.
import { useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';

import { SeverityBadge, StatusBadge } from '../components/Badges';
import { PageHeader } from '../components/PageHeader';
import { useAction, useApproveAction, useDenyAction, useUndoAction } from '../lib/queries';

const DENIAL_REASONS = [
  { value: 'false_positive', label: 'False positive - the detection itself was wrong' },
  { value: 'wrong_playbook', label: 'Detection was correct - wrong response/playbook' },
  { value: 'other', label: 'Other (explain below)' },
] as const;

const FEATURE_LABELS: Record<string, string> = {
  n_events: 'Events in window',
  file_mod_rate: 'File modification rate',
  write_read_ratio: 'Write/read ratio',
  rename_rate: 'Rename rate',
  unique_extensions_touched: 'Unique extensions touched',
  event_mask: 'Event mask',
  entropy_score: 'Entropy score',
  encryption_rate: 'Encryption rate',
};

const FEATURE_ORDER = Object.keys(FEATURE_LABELS);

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

  if (isLoading) return <p className="mut">Loading…</p>;
  if (error) return <p style={{ color: 'var(--primary-red)' }}>{error.message}</p>;
  if (!action) return <p className="mut">Alert not found.</p>;

  const reasonToSend = denialReason === 'other' && denialNote ? denialNote : denialReason;
  const mlDetection = action.trigger.ml_detection;

  return (
    <section className="screen">
      <PageHeader title="Response Actions" sub="Approve, deny, or undo the automatic response" back={{ label: `Alert ${action.action_id.slice(0, 10)}`, onClick: () => navigate('/alerts') }} />

      <div className="grid">
        <div className="card c6" style={{ alignSelf: 'start' }}>
          <h3 className="rule">Alert summary</h3>
          <div className="pad">
            <dl>
              <dt>Alert</dt>
              <dd className="mono">{action.action_id}</dd>
              <dt>Severity</dt>
              <dd>
                <SeverityBadge riskTier={action.trigger.risk_tier} />
              </dd>
              <dt>Host</dt>
              <dd>{action.host}</dd>
              <dt>Process</dt>
              <dd>
                {action.entity}
                {action.trigger.process_id != null ? ` (PID ${action.trigger.process_id})` : ''}
              </dd>
              <dt>Playbook</dt>
              <dd>{action.playbook_name}</dd>
              <dt>Current state</dt>
              <dd>
                <StatusBadge status={action.status} />
              </dd>
              {action.human_decision && (
                <>
                  <dt>Analyst decision</dt>
                  <dd>
                    {action.human_decision}
                    {action.denial_reason ? ` · ${action.denial_reason}` : ''}
                  </dd>
                </>
              )}
            </dl>
          </div>

          <h3 className="rule">Evidence</h3>
          <div className="pad">
            {mlDetection ? (
              <>
                <dl className="evid">
                  {FEATURE_ORDER.filter((k) => mlDetection[k] !== undefined).map((k) => (
                    <FeatureRow key={k} label={FEATURE_LABELS[k]} value={mlDetection[k]} />
                  ))}
                </dl>
                <div className="note" style={{ marginTop: 16 }}>
                  Real feature vector from this alert's ML scoring window (backend/ml_scoring.py). No attribution/
                  SHAP computation exists in this project yet -{' '}
                  <button type="button" className="link" onClick={() => navigate(`/alerts/${action.action_id}/shap`)}>
                    see why
                  </button>
                  .
                </div>
              </>
            ) : (
              <p className="mut">No ML feature vector for this alert (not an ML-sourced trigger).</p>
            )}
          </div>
        </div>

        <div className="c6" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
          {action.status === 'pending_approval' && (
            <>
              <div className="card">
                <h3>Approve</h3>
                <div className="pad" style={{ paddingTop: 0 }}>
                  <p className="mut" style={{ marginBottom: 14 }}>
                    Confirms the automatic response ({action.playbook_name}) should proceed.
                  </p>
                  <button type="button" className="btn p" disabled={approve.isPending} onClick={() => approve.mutate(action.action_id)}>
                    {approve.isPending ? 'Approving…' : 'Approve response'}
                  </button>
                  {approve.isError && <p style={{ color: 'var(--primary-red)', fontSize: 13, marginTop: 8 }}>{approve.error.message}</p>}
                </div>
              </div>

              <div className="opt dz">
                <b>Deny</b>
                {!showDenyForm ? (
                  <button type="button" className="btn" onClick={() => setShowDenyForm(true)}>
                    Deny response…
                  </button>
                ) : (
                  <>
                    <p className="mut">Why is this being denied?</p>
                    {DENIAL_REASONS.map((r) => (
                      <label key={r.value} style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 14 }}>
                        <input
                          type="radio"
                          name="denial_reason"
                          value={r.value}
                          checked={denialReason === r.value}
                          onChange={() => setDenialReason(r.value)}
                        />
                        {r.label}
                      </label>
                    ))}
                    {denialReason === 'other' && (
                      <textarea
                        className="ta"
                        value={denialNote}
                        onChange={(e) => setDenialNote(e.target.value)}
                        placeholder="e.g. Scheduled backup job, verified with host owner"
                        rows={2}
                      />
                    )}
                    <label style={{ display: 'flex', alignItems: 'center', fontSize: 14 }}>
                      <input type="checkbox" checked={confirmChecked} onChange={(e) => setConfirmChecked(e.target.checked)} />
                      I confirm I am authorised to deny this response.
                    </label>
                    <button
                      type="button"
                      className="btn d"
                      disabled={!confirmChecked || deny.isPending}
                      onClick={() => deny.mutate({ actionId: action.action_id, denialReason: reasonToSend })}
                    >
                      {deny.isPending ? 'Denying…' : 'Confirm deny'}
                    </button>
                    {deny.isError && <p style={{ color: 'var(--primary-red)', fontSize: 13 }}>{deny.error.message}</p>}
                  </>
                )}
              </div>
            </>
          )}

          {action.status === 'executed' && (
            <div className="card">
              <h3>Undo</h3>
              <div className="pad" style={{ paddingTop: 0 }}>
                <p className="mut" style={{ marginBottom: 14 }}>
                  Reverses the reversible parts of this response (results above list which actions were actually
                  reversible).
                </p>
                <button type="button" className="btn" disabled={undo.isPending} onClick={() => undo.mutate(action.action_id)}>
                  {undo.isPending ? 'Reverting…' : 'Undo response'}
                </button>
                {undo.isError && <p style={{ color: 'var(--primary-red)', fontSize: 13, marginTop: 8 }}>{undo.error.message}</p>}
              </div>
            </div>
          )}

          {(action.status === 'denied' || action.status === 'undone') && (
            <div className="card">
              <div className="pad mut">
                This alert is already resolved ({action.status === 'denied' ? 'denied' : 'undone'}) - no further action
                available.
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

function FeatureRow({ label, value }: { label: string; value: unknown }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>{typeof value === 'number' ? value.toFixed(4).replace(/0+$/, '').replace(/\.$/, '') : String(value)}</dd>
    </>
  );
}
