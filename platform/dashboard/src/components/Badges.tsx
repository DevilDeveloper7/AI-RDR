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
import type { ActionRecord, ActionStatus, Trigger } from '../lib/types';
import { Icon } from '../lib/icons';

type Tone = 'crit' | 'high' | 'med' | 'ok' | 'info' | 'gr';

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

const STATUS_LABELS: Record<ActionStatus, string> = {
  pending_approval: 'Pending approval',
  executed: 'Executed',
  denied: 'Denied',
  undone: 'Reverted',
};

const STATUS_TONE: Record<ActionStatus, Tone> = {
  pending_approval: 'high',
  executed: 'ok',
  denied: 'gr',
  undone: 'gr',
};

const STATUS_ICON: Record<ActionStatus, string> = {
  pending_approval: 'clock',
  executed: 'check',
  denied: 'xc',
  undone: 'minus',
};

export function StatusBadge({ status }: { status: ActionStatus }) {
  return (
    <Tag tone={STATUS_TONE[status]} icon={STATUS_ICON[status]}>
      {STATUS_LABELS[status]}
    </Tag>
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
  const processName = action.trigger.ml_detection?.process_name;
  const pid = action.trigger.process_id != null ? ` (PID ${action.trigger.process_id})` : '';
  // window_start_at (real gap found 2026-11-07, user-reported): the real
  // auditd/Wazuh timestamp this activity was FIRST observed, distinct
  // from the Timestamp column's own created_at (when ARM processed the
  // trigger - can lag by up to IRDP's poll interval). Honestly labeled
  // "since", never "process started" - auditd carries no true
  // process-start-time field (see types.ts's own Detection.window_start_at
  // docstring).
  const windowStartAt = action.trigger.ml_detection?.window_start_at;
  const since = windowStartAt ? (
    <div className="mut" style={{ fontSize: '0.85em' }} title={`First observed at ${windowStartAt}`}>
      since {new Date(windowStartAt).toLocaleTimeString()}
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
