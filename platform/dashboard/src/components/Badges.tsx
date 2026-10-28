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
import type { ActionStatus, Trigger } from '../lib/types';
import { Icon } from '../lib/icons';

type Tone = 'crit' | 'high' | 'med' | 'ok' | 'info' | 'gr';

function Tag({ tone, icon, children }: { tone: Tone; icon?: string; children: React.ReactNode }) {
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

// Used by the Threat Intelligence page (real `matched` boolean only - this
// project's `ThreatIntelResult` has no 4-level reputation scale, so this
// deliberately stays a 2-state badge rather than inventing
// Malicious/Suspicious/Unknown/Clean gradations the backend can't back up).
export function MatchBadge({ matched }: { matched: boolean }) {
  return matched ? (
    <Tag tone="crit" icon="alert">
      Matched
    </Tag>
  ) : (
    <Tag tone="ok" icon="check">
      No match
    </Tag>
  );
}
