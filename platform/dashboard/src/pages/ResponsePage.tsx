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

import { ContainmentBadge, ResponseStateBadge, SeverityBadge, Tag } from '../components/Badges';
import { PageHeader } from '../components/PageHeader';
import { ShapExplanationPanel } from '../components/ShapExplanationPanel';
import { useAction, useAlertExplanation, useApproveAction, useDenyAction, useUndoAction } from '../lib/queries';
import { actionStepLabel, humanizeDetailKey, playbookDescription } from '../lib/playbooks';
import type { ActionResult, RelatedContainment } from '../lib/types';

const DENIAL_REASONS = [
  { value: 'false_positive', label: 'False positive - the detection itself was wrong' },
  { value: 'wrong_playbook', label: 'Detection was correct - wrong response/playbook' },
  // Added 2026-10-29: distinct from false_positive (the detection fired
  // correctly - the file really was touched) and from wrong_playbook
  // (the response itself is correct too) - for our OWN authorized
  // activity tripping a real detection, e.g. an administrator's own
  // honey-file create/edit/delete (see HoneyFilesPage's own note: those
  // are expected to raise a genuine Honey-File Trigger alert). A plain
  // string, like every other reason here - only "false_positive" is
  // ever trusted as an ML training signal (backend/arm.py's own
  // DENIAL_REASON_FALSE_POSITIVE), so this is safe to add without
  // touching that logic.
  { value: 'confirmed_authorized_activity', label: 'This action has been confirmed - e.g. our own honey-file create/edit/delete' },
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

// Ported from pipeline/features/event_categories.py's own BIT_NAMES - the
// real bitmask vocabulary this backend's ML feature extraction uses, not
// invented here. A raw integer like "2048" means nothing to an analyst;
// this decodes it into the category names that bit actually represents.
const EVENT_MASK_BITS: Array<[number, string]> = [
  [1 << 0, 'File access'],
  [1 << 1, 'File modify'],
  [1 << 2, 'File delete'],
  [1 << 3, 'Process spawn'],
  [1 << 4, 'Process (other)'],
  [1 << 5, 'Network'],
  [1 << 6, 'Registry'],
  [1 << 7, 'Crypto operation'],
  [1 << 8, 'Thread control'],
  [1 << 9, 'Service control'],
  [1 << 10, 'Syscall (generic)'],
  [1 << 11, 'Authentication'],
  [1 << 12, 'Anomaly (other)'],
];

function decodeEventMask(mask: number): string {
  const names = EVENT_MASK_BITS.filter(([bit]) => (mask & bit) !== 0).map(([, name]) => name);
  return names.length ? names.join(', ') : 'None';
}

export function ResponsePage() {
  const { actionId } = useParams<{ actionId: string }>();
  const navigate = useNavigate();
  const { data: action, isLoading, error } = useAction(actionId);
  // Called before any early return below (Rules of Hooks) - only
  // actually fetches once action.trigger.ml_detection is present.
  const explanation = useAlertExplanation(action?.trigger.ml_detection ? action.action_id : undefined);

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
  // Keyed by playbook_id (the real, stable field - see lib/types.ts's
  // ActionRecord), not playbook_name. undefined only if the backend ever
  // adds a PB-05+ this frontend doesn't know about yet - handled honestly
  // below (description dt/dd is simply omitted), never a fabricated guess.
  const description = playbookDescription(action.playbook_id);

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
              {/* Real gap found live, 2026-11-15: this screen showed a
                  severity with no way to find the specific detection/
                  score behind it on the Live Event Stream screen -
                  action.trigger.detection_id (same id as
                  mlDetection.detection_id) is the join key for both
                  directions. Absent for non-ML-sourced triggers
                  (honey-file-only), same condition as mlDetection itself. */}
              {mlDetection?.detection_id && (
                <>
                  <dt>Detection</dt>
                  <dd className="mono">{mlDetection.detection_id}</dd>
                </>
              )}
              <dt>Host</dt>
              <dd>{action.host}</dd>
              <dt>Process</dt>
              <dd>
                {/* Real fix, 2026-10-29: this used to show action.entity
                    unlabeled - entity is risk_fusion.py's own host[:pid]
                    identifier, never an actual process name, and falls
                    back to the bare host when there's no pid at all (the
                    exact alert that surfaced this gap: action_id
                    9fdda1f7f651b482 showed "Process: airdr-target" with
                    no PID). mlDetection.process_name is the real exe off
                    the underlying auditd record when it was captured -
                    honest "not captured" fallback otherwise, same
                    convention as FeatureRow's null handling below, never
                    a silent re-fallback to entity/host. */}
                {/* Real gap found live, 2026-12-01: a honeyfile_triggered
                    alert from M3 has no mlDetection at all, so this showed
                    "Not captured" even when M3 had already correlated a
                    real process name via Falco. Same fallback Badges.tsx's
                    ProcessActivityCell now uses - trigger.process_name is
                    the same top-level field process_id already relied on
                    for exactly this reason. */}
                {(mlDetection?.process_name ?? action.trigger.process_name) ? (
                  <>
                    {mlDetection?.process_name ?? action.trigger.process_name}
                    {action.trigger.process_id != null ? ` (PID ${action.trigger.process_id})` : ''}
                  </>
                ) : (
                  <span className="mut">
                    Not captured for this alert
                    {action.trigger.process_id != null ? ` (PID ${action.trigger.process_id})` : ''}
                  </span>
                )}
              </dd>
              <dt>User</dt>
              <dd>
                {mlDetection?.user_id ? (
                  mlDetection.user_id
                ) : (
                  <span className="mut">Not captured for this alert</span>
                )}
              </dd>
              <dt>Playbook</dt>
              <dd>{action.playbook_name}</dd>
              <dt>What it does</dt>
              <dd>
                {description ?? (
                  <span className="mut">No description available for this playbook ({action.playbook_id}).</span>
                )}
              </dd>
              <dt>Current state</dt>
              <dd>
                <ResponseStateBadge action={action} />
              </dd>
              {action.human_decision && (
                <>
                  <dt>Analyst decision</dt>
                  <dd>
                    {action.human_decision}
                    {action.denial_reason ? ` · ${action.denial_reason}` : ''}
                    {(action.approved_by ?? action.denied_by) ? ` · by ${action.approved_by ?? action.denied_by}` : ''}
                  </dd>
                </>
              )}
              {action.undone_by && (
                <>
                  <dt>Undone by</dt>
                  <dd>
                    {action.undone_by}
                    {action.undone_at ? ` · ${new Date(action.undone_at).toLocaleString()}` : ''}
                  </dd>
                </>
              )}
            </dl>
          </div>

          <h3 className="rule">Evidence</h3>
          <div className="pad">
            {mlDetection ? (
              <>
                {explanation.data?.available && (
                  <div className="note" style={{ marginBottom: 16 }}>
                    <b>
                      {((explanation.data.ransomware_probability ?? 0) * 100).toFixed(0)}% ransomware likelihood
                    </b>{' '}
                    <span className="mut">
                      ({explanation.data.model}, flags at {((explanation.data.threshold ?? 0) * 100).toFixed(0)}%)
                    </span>
                    <p style={{ margin: '6px 0 0' }}>{explanation.data.explanation_line}</p>
                  </div>
                )}
                <dl className="evid">
                  {FEATURE_ORDER.filter((k) => mlDetection[k] !== undefined).map((k) => (
                    <FeatureRow key={k} feature={k} label={FEATURE_LABELS[k]} value={mlDetection[k]} />
                  ))}
                </dl>
                <div className="note" style={{ marginTop: 16 }}>
                  Real feature vector from this alert's ML scoring window (backend/ml_scoring.py) - the full
                  per-feature attribution is below.
                </div>
              </>
            ) : (
              <p className="mut">No ML feature vector for this alert (not an ML-sourced trigger).</p>
            )}
          </div>
        </div>

        <div className="c6" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
          <div className="card">
            <h3 className="rule">What this playbook did</h3>
            <div className="pad">
              {action.results.length === 0 ? (
                <p className="mut">
                  {(action.related_containment?.length ?? 0) > 0
                    ? action.status === 'pending_approval'
                      ? "This playbook's own steps have not run yet - awaiting approval. The process itself was already handled by the containment case below."
                      : "This playbook's own steps have not run. The process itself was handled by the containment case below."
                    : action.status === 'pending_approval'
                      ? 'Nothing has run yet - awaiting approval.'
                      : 'Nothing has run yet.'}
                </p>
              ) : (
                <ul className="tl">
                  {action.results.map((result, i) => (
                    <ResultRow key={`${result.action}-${i}`} result={result} />
                  ))}
                </ul>
              )}
            </div>
          </div>

          {(action.related_containment?.length ?? 0) > 0 && (
            <div className="card">
              <h3 className="rule">What happened to the process</h3>
              <div className="pad">
                {action.related_containment!.map((c) => (
                  <ContainmentCase key={c.action_id} containment={c} onOpen={() => navigate(`/alerts/${c.action_id}/response`)} />
                ))}
              </div>
            </div>
          )}

          {!(action.related_containment?.length) && action.fast_containment?.withheld && (
            <div className="card">
              <h3 className="rule">Automatic fast kill</h3>
              <div className="pad mut">
                Withheld - no quorum. A fast kill needs at least two independent signal groups, one of them ML or
                threat intel; this alert had {action.fast_containment.groups?.length ? action.fast_containment.groups.join(', ') : 'none'}.
                The process was not touched automatically; it waits for your decision below.
              </div>
            </div>
          )}

          {action.status === 'pending_approval' && (
            <>
              <div className="card">
                <h3>Approve</h3>
                <div className="pad" style={{ paddingTop: 0 }}>
                  <p className="mut" style={{ marginBottom: 14 }}>
                    Confirms the automatic response ({action.playbook_name}) should proceed.
                    {description ? ` This ${action.playbook_name} playbook ${description.charAt(0).toLowerCase()}${description.slice(1)}` : ''}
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

          {/* Task "fast-path freeze" (2026-12-02) - a PB-FAST-FREEZE record
              stays status=="executed" for its whole lifecycle (see lib/
              types.ts's own ActionRecord comment on why), so the generic
              Undo card below needs to know the difference between "still
              frozen, waiting on a slower corroborating signal" (Undo =
              release it right now instead of waiting) and "already
              confirmed malicious and terminated" (nothing left to undo -
              termination is non-reversible, same as every other
              playbook's own terminate_process step). */}
          {action.playbook_id === 'PB-FAST-FREEZE' && action.corroboration_status === 'confirmed' && (
            <div className="card">
              <div className="pad mut">
                This process was frozen automatically, then confirmed malicious by a later detection
                {action.corroborated_by?.risk_tier ? ` (${action.corroborated_by.risk_tier}-tier signal)` : ''} and
                terminated. Termination is not reversible - no further action available.
              </div>
            </div>
          )}

          {action.status === 'executed' && !(action.playbook_id === 'PB-FAST-FREEZE' && action.corroboration_status === 'confirmed') && (
            <div className="card">
              <h3>{action.playbook_id === 'PB-FAST-FREEZE' ? 'Release' : 'Undo'}</h3>
              <div className="pad" style={{ paddingTop: 0 }}>
                <p className="mut" style={{ marginBottom: 14 }}>
                  {action.playbook_id === 'PB-FAST-FREEZE' ? (
                    <>
                      This process is frozen while a slower, corroborating signal (ML scoring, threat intel, or a
                      honey-file touch) is still awaited. It releases itself automatically if nothing corroborates -
                      use this to release it right now instead of waiting.
                    </>
                  ) : (
                    'Reverses the reversible parts of this response (results above list which actions were actually reversible).'
                  )}
                </p>
                <button type="button" className="btn" disabled={undo.isPending} onClick={() => undo.mutate(action.action_id)}>
                  {undo.isPending
                    ? 'Reverting…'
                    : action.playbook_id === 'PB-FAST-FREEZE'
                      ? 'Release process now'
                      : 'Undo response'}
                </button>
                {undo.isError && <p style={{ color: 'var(--primary-red)', fontSize: 13, marginTop: 8 }}>{undo.error.message}</p>}
              </div>
            </div>
          )}

          {(action.status === 'denied' || action.status === 'undone') && (
            <div className="card">
              <div className="pad mut">
                {action.status === 'denied' ? (
                  'This alert is already resolved (denied) - no further action available.'
                ) : action.playbook_id === 'PB-FAST-FREEZE' ? (
                  'This process has been released - either nothing corroborated the freeze before its deadline, or it was released manually. No further action available.'
                ) : (
                  'This alert is already resolved (undone) - no further action available.'
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {mlDetection && (
        <>
          <h3 style={{ margin: '28px 0 14px', fontSize: 15, fontWeight: 650 }}>
            Full per-feature model attribution
          </h3>
          {explanation.isLoading ? (
            <div className="card">
              <div className="pad mut">Loading attribution…</div>
            </div>
          ) : explanation.data?.available && explanation.data.contributions ? (
            <div className="grid">
              <ShapExplanationPanel data={explanation.data} />
            </div>
          ) : (
            <div className="card">
              <div className="pad mut">
                No feature attribution available for this alert - the explanation couldn't be computed, or this
                alert's ML-sourced trigger has no SHAP attribution yet.
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}

function ContainmentCase({ containment, onOpen }: { containment: RelatedContainment; onOpen: () => void }) {
  return (
    <div style={{ marginBottom: 12 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
        <ContainmentBadge containment={containment} />
        <span className="mut">
          {containment.playbook_name ?? containment.playbook_id} ·{' '}
          <button type="button" className="btn" style={{ padding: '2px 8px' }} onClick={onOpen}>
            Case {containment.action_id.slice(0, 10)}
          </button>
        </span>
      </div>
      <ul className="tl">
        {containment.results.map((r, i) => (
          <ResultRow
            key={`${r.action}-${i}`}
            result={{
              action: r.action,
              status: r.status,
              reversible: null,
              timestamp: r.timestamp ?? '',
              detail: r.origin ? { origin: r.origin } : undefined,
            }}
          />
        ))}
      </ul>
    </div>
  );
}

function ResultRow({ result }: { result: ActionResult }) {
  const label = actionStepLabel(result.action);
  const tone = result.status === 'success' ? 'ok' : result.status === 'failed' ? 'crit' : 'gr';
  const icon = result.status === 'success' ? 'check' : result.status === 'failed' ? 'xc' : 'minus';
  const detailEntries = result.detail ? Object.entries(result.detail) : [];

  return (
    <li className={result.status === 'failed' ? 'hot' : undefined}>
      <time>{new Date(result.timestamp).toLocaleTimeString()}</time>
      <span style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}>
        <span style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          <b>{label}</b>
          <Tag tone={tone} icon={icon}>
            <span className="capitalize">{result.status}</span>
          </Tag>
        </span>
        {detailEntries.length > 0 && (
          <span className="mut mono" style={{ fontSize: 12 }}>
            {detailEntries.map(([k, v]) => `${humanizeDetailKey(k)}: ${String(v)}`).join(' · ')}
          </span>
        )}
      </span>
    </li>
  );
}

function FeatureRow({ feature, label, value }: { feature: string; label: string; value: unknown }) {
  if (value === null || value === undefined) {
    // entropy_score/encryption_rate genuinely aren't captured on the live
    // path yet (no byte-level entropy capture - backend/ml_scoring.py's
    // own docstring) - say that plainly instead of printing the literal
    // string "null", which told a reader nothing.
    return (
      <>
        <dt>{label}</dt>
        <dd className="mut">Not captured (no live byte-level capture yet)</dd>
      </>
    );
  }
  if (feature === 'event_mask' && typeof value === 'number') {
    return (
      <>
        <dt>{label}</dt>
        <dd>
          {decodeEventMask(value)} <span className="mono mut" style={{ fontSize: 12 }}>({value})</span>
        </dd>
      </>
    );
  }
  return (
    <>
      <dt>{label}</dt>
      <dd>{typeof value === 'number' ? value.toFixed(4).replace(/0+$/, '').replace(/\.$/, '') : String(value)}</dd>
    </>
  );
}
