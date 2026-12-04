// Severity/status/reputation badges shared across pages - task F1.1/
// F1.2/F1.3, reskinned onto the team's M6 `.tag` design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/components/Badge.jsx) while
// keeping every real export this project's pages already depend on
// (SeverityBadge, StatusBadge, detectionTypeLabel) and their real backend
// vocabulary unchanged:
//
// Status labels are the REAL backend vocabulary (pending_approval/
// executed/denied/undone - backend/arm.py), NOT the team design's own
// mismatched state labels (Frozen·verifying/Thawed/Isolated/Acknowledged)
// - planning/dashboard-implementation-task-breakdown.md's "Open
// decisions" already settled this: using the design's labels here would
// imply response states (freeze/thaw/isolate as independently-tracked
// stages) the backend genuinely doesn't have.
import { useEffect, useState } from 'react';

import type { ActionRecord, ActionStatus, ContainmentState, RelatedContainment, Trigger } from '../lib/types';
import { Icon } from '../lib/icons';
import { strongestContainment } from '../lib/containment';

type Tone = 'crit' | 'high' | 'med' | 'ok' | 'info' | 'gr';

// See ProcessActivityCell's own "since" comment (2026-11-18 gap) for why
// this exists: time-only formatting is fine same-day, actively misleading
// once `isoTimestamp` lands on an earlier calendar date than now (a
// backlog-catchup scenario).
function formatSince(isoTimestamp: string): string {
  const then = new Date(isoTimestamp);
  const now = new Date();
  const sameDay =
    then.getFullYear() === now.getFullYear() &&
    then.getMonth() === now.getMonth() &&
    then.getDate() === now.getDate();
  return sameDay ? then.toLocaleTimeString() : `${then.toLocaleDateString()} ${then.toLocaleTimeString()}`;
}

export function Tag({ tone, icon, children }: { tone: Tone; icon?: string; children: React.ReactNode }) {
  return (
    <span className={`tag ${tone}`}>
      {icon && <Icon name={icon} />}
      {children}
    </span>
  );
}

const SEVERITY_TONE: Record<string, Tone> = { critical: 'crit', high: 'high', medium: 'med', low: 'gr' };

export function SeverityBadge({ riskTier }: { riskTier?: Trigger['risk_tier'] }) {
  if (!riskTier) {
    return <span className="mut" style={{ fontSize: 13 }}>—</span>;
  }
  return (
    <Tag tone={SEVERITY_TONE[riskTier] ?? 'gr'} icon="alert">
      <span className="capitalize">{riskTier}</span>
    </Tag>
  );
}

// 'logged' added 2026-11-19 (real gap found live): a low-risk trigger
// gets status: "logged" from backend/arm.py (no playbook, passive
// monitoring only) - this map didn't have an entry for it, so
// STATUS_LABELS[status]/STATUS_TONE[status]/STATUS_ICON[status] all
// silently evaluated to `undefined` for every such record, rendering as
// a blank badge here and literal "undefined" text in the Live Event
// Stream's own equivalent map (lib/liveEventStream.ts).
const STATUS_LABELS: Record<ActionStatus, string> = {
  pending_approval: 'Pending approval',
  executed: 'Executed',
  denied: 'Denied',
  undone: 'Reverted',
  logged: 'Logged (monitoring only)',
};

const STATUS_TONE: Record<ActionStatus, Tone> = {
  pending_approval: 'high',
  executed: 'ok',
  denied: 'gr',
  undone: 'gr',
  logged: 'info',
};

const STATUS_ICON: Record<ActionStatus, string> = {
  pending_approval: 'clock',
  executed: 'check',
  denied: 'xc',
  undone: 'minus',
  logged: 'file',
};

export function StatusBadge({ status }: { status: ActionStatus }) {
  return (
    <Tag tone={STATUS_TONE[status]} icon={STATUS_ICON[status]}>
      {STATUS_LABELS[status]}
    </Tag>
  );
}

// Task "fast-path freeze" (2026-12-02) - this file's own top comment
// explains why the team design's "Frozen·verifying/Thawed/Isolated"
// labels were rejected for the GENERAL status vocabulary above: the
// backend didn't track those as real, independently-tracked stages. For
// PB-FAST-FREEZE records specifically, it now genuinely does
// (backend/arm.py's `pending_corroboration`/`corroboration_status` -
// "pending"/"confirmed"/"cleared_no_corroboration") - so this is an
// ADDITIVE badge, scoped to exactly that one playbook_id, not a change to
// StatusBadge/ActionStatus/STATUS_LABELS above or to what any OTHER
// playbook's "executed" status means.
const FAST_FREEZE_PLAYBOOK_ID = 'PB-FAST-FREEZE';

// Live "releases in Xs" countdown, ticking locally from `deadline` (a
// plain ISO timestamp - backend/arm.py's own `_epoch_to_iso()`) - no
// polling, no extra backend call: the deadline itself never changes once
// the record is created, only the client's own idea of "now" does.
function FreezeCountdown({ deadline }: { deadline: string }) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  const remainingSeconds = Math.ceil((new Date(deadline).getTime() - now) / 1000);
  if (remainingSeconds <= 0) {
    return <span className="mut" style={{ fontSize: 12 }}>resolving…</span>;
  }
  const minutes = Math.floor(remainingSeconds / 60);
  const seconds = remainingSeconds % 60;
  const formatted = minutes > 0 ? `${minutes}m ${seconds}s` : `${seconds}s`;
  return (
    <span className="mut" style={{ fontSize: 12 }}>
      releases automatically in {formatted} unless confirmed
    </span>
  );
}

// The real consumer of ActionRecord's 5 fast-freeze-only fields (lib/
// types.ts) - every OTHER playbook falls straight through to the
// unmodified StatusBadge above, zero behavior change for them.
const CONTAINMENT_LABEL: Record<ContainmentState, string> = {
  frozen: 'Process frozen',
  terminated: 'Process terminated',
  released: 'Process released',
  failed: 'Containment failed',
};
const CONTAINMENT_TONE: Record<ContainmentState, Tone> = { frozen: 'high', terminated: 'ok', released: 'gr', failed: 'crit' };
const CONTAINMENT_ICON: Record<ContainmentState, string> = { frozen: 'clock', terminated: 'check', released: 'minus', failed: 'xc' };

export function ContainmentBadge({ containment }: { containment: RelatedContainment }) {
  return (
    <Tag tone={CONTAINMENT_TONE[containment.state]} icon={CONTAINMENT_ICON[containment.state]}>
      {CONTAINMENT_LABEL[containment.state]}
    </Tag>
  );
}

export function ResponseStateBadge({ action }: { action: ActionRecord }) {
  if (action.playbook_id !== FAST_FREEZE_PLAYBOOK_ID) {
    // 2026-12-04: an ML / threat-intel alert's own status only covers its
    // own playbook (often still "pending approval"). Show what actually
    // happened to the process too, from the linked containment case, so
    // the list doesn't say "pending" for a process that is already dead.
    const containment = strongestContainment(action.related_containment);
    const withheld = !containment && action.fast_containment?.withheld;
    if (!containment && !withheld) return <StatusBadge status={action.status} />;
    return (
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
        {containment ? (
          <ContainmentBadge containment={containment} />
        ) : (
          <Tag tone="gr" icon="minus">
            Fast kill withheld · no quorum
          </Tag>
        )}
        <StatusBadge status={action.status} />
      </div>
    );
  }

  // `action.status` (not `corroboration_status`) is the authoritative
  // "is this actually released" check - `sweep_expired_fast_freezes()`'s
  // own auto-release AND a human clicking "Release process now" below
  // both go through the same real `undo()` (backend/arm.py), which only
  // ever sets `status`, never `corroboration_status` (it has no idea this
  // field exists - a manual release must show "released" here too, not
  // keep showing a stale "pending" countdown just because
  // corroboration_status was never updated for THAT path).
  if (action.status === 'undone') {
    return (
      <Tag tone="gr" icon="minus">
        Thawed · released
      </Tag>
    );
  }
  if (action.corroboration_status === 'confirmed') {
    return (
      <Tag tone="ok" icon="check">
        Isolated · confirmed
      </Tag>
    );
  }
  // "pending" (or, defensively, any unrecognized/missing value - a record
  // this old or this malformed is still genuinely frozen right now, never
  // treated as resolved by default).
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
      <Tag tone="high" icon="clock">
        Frozen · verifying
      </Tag>
      {action.corroboration_deadline && <FreezeCountdown deadline={action.corroboration_deadline} />}
    </div>
  );
}

// Detection type (design: "Honey-File Trigger" vs "ML Behavioural
// Detection") - derived from trigger.signals, matching the real field
// the gap-analysis doc already confirmed this maps onto.
export function detectionTypeLabel(trigger: Trigger): string {
  const signals = trigger.signals ?? [];
  if (trigger.honeyfile_triggered || signals.includes('honeyfile')) return 'Honey-File Trigger';
  if (signals.includes('ml_anomaly')) return 'ML Behavioural Detection';
  if (signals.includes('threat_intel')) return 'Threat Intelligence Match';
  return signals.join(', ') || '—';
}

// "Process / activity" column (Dashboard's live feed, AlertsPage's
// table) - real gap found live 2026-10-29, same root cause ResponsePage's
// own "Process" field was already fixed for (see its comment): both
// tables used to render `action.entity` here, which is risk_fusion.py's
// host[:pid] identifier, never an actual process name - showing it under
// a "Process" header is exactly as misleading as ResponsePage's old
// "Process: airdr-target" bug was. `mlDetection.process_name` is the
// real exe off the underlying auditd record when it was captured; "Not
// captured" (never a silent re-fallback to entity/host) otherwise -
// shortened from ResponsePage's own "Not captured for this alert" to fit
// a dense table row, full wording kept in the title tooltip.
export function ProcessActivityCell({ action }: { action: ActionRecord }) {
  // Real gap found live, 2026-12-01: a honeyfile_triggered alert posted
  // directly by M3 (ansible-devops-staff's run_m3_watcher.py) has no
  // ml_detection at all - it was never ML-scored - so this always rendered
  // "Not captured" for honeyfile touches even when M3 had already
  // correlated a real process name via Falco. trigger.process_name is the
  // same top-level field process_id already used for exactly this reason;
  // ml_detection.process_name (a genuinely ML-scored detection) still wins
  // when both are present, since it carries the fuller, scored record.
  const processName = action.trigger.ml_detection?.process_name ?? action.trigger.process_name;
  const pid = action.trigger.process_id != null ? ` (PID ${action.trigger.process_id})` : '';
  // window_start_at (real gap found 2026-11-07, user-reported): the real
  // auditd/Wazuh timestamp this activity was FIRST observed, distinct
  // from the Timestamp column's own created_at (when ARM processed the
  // trigger - can lag by up to IRDP's poll interval). Honestly labeled
  // "since", never "process started" - auditd carries no true
  // process-start-time field (see types.ts's own Detection.window_start_at
  // docstring).
  //
  // Second real gap found live 2026-11-18 (user-reported): this used to
  // render time-only (toLocaleTimeString()), which was a safe
  // simplification when the only expected lag was IRDP's own poll
  // interval (same calendar day) - but a backlog-catchup scenario (a
  // detection pipeline that was down for a while, now processing days-old
  // queued events) can put `windowStartAt` on an earlier calendar date
  // than "now" entirely. Dropping the date then renders a row that looks
  // IMPOSSIBLE ("since 3:43 PM" sitting next to a Timestamp column
  // several hours EARLIER the same displayed day, because the real event
  // was actually 2 days before) rather than just stale. Only show the
  // date when it's not today - the common case (real-time processing)
  // stays exactly as concise as before.
  const windowStartAt = action.trigger.ml_detection?.window_start_at;
  const since = windowStartAt ? (
    <div className="mut" style={{ fontSize: '0.85em' }} title={`First observed at ${windowStartAt}`}>
      since {formatSince(windowStartAt)}
    </div>
  ) : null;
  if (processName) {
    return (
      <>
        <div>
          {processName}
          {pid}
        </div>
        {since}
      </>
    );
  }
  return (
    <>
      <span className="mut" title="Not captured for this alert">
        Not captured{pid}
      </span>
      {since}
    </>
  );
}

// Used by the Threat Intelligence page - task B1.2's real
// `reputation_tier` mapping (backend/risk_fusion.py's reputation_tier(),
// over VirusTotal's actual vendor-detection count), not a fabricated
// scale: "unknown" is a real, honest state (no vendor-count data at all -
// e.g. a local-fallback-sourced result), never silently shown as "clean".
const REPUTATION_TONE: Record<string, Tone> = {
  malicious: 'crit',
  suspicious: 'med',
  clean: 'ok',
  unknown: 'gr',
};

const REPUTATION_ICON: Record<string, string> = {
  malicious: 'alert',
  suspicious: 'warn2',
  clean: 'check',
  unknown: 'minus',
};

export function ReputationBadge({ tier }: { tier: string }) {
  return (
    <Tag tone={REPUTATION_TONE[tier] ?? 'gr'} icon={REPUTATION_ICON[tier]}>
      <span className="capitalize">{tier}</span>
    </Tag>
  );
}
