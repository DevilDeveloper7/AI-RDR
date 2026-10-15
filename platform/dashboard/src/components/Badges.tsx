// Severity/status badges shared by Alerts, Dashboard, and Response - task
// F1.1/F1.2/F1.3. Severity colors match the real Figma design's own
// coding (critical=red, high=orange, medium=amber/yellow, low=gray) -
// confirmed via a direct image pull of the Alerts screen (node 43:1924),
// since the Figma structured-data API was rate-limited (429, Figma's own
// starter-plan API quota) at the time this was built; the image-export
// endpoint is a separate quota and was available.
//
// Status labels are the REAL backend vocabulary (pending_approval/
// executed/denied/undone - backend/arm.py), NOT the design's own
// mismatched state labels (Frozen·verifying/Thawed/Isolated/Acknowledged)
// - planning/dashboard-implementation-task-breakdown.md's "Open
// decisions" already settled this: using the design's labels here would
// imply response states (freeze/thaw/isolate as independently-tracked
// stages) the backend genuinely doesn't have. Colors still borrow the
// design's visual language where a reasonable mapping exists.
import type { ActionStatus, Trigger } from '../lib/types';

const SEVERITY_STYLES: Record<string, string> = {
  critical: 'bg-red-100 text-red-700',
  high: 'bg-orange-100 text-orange-700',
  medium: 'bg-amber-100 text-amber-700',
  low: 'bg-gray-100 text-gray-600',
};

export function SeverityBadge({ riskTier }: { riskTier?: Trigger['risk_tier'] }) {
  if (!riskTier) {
    return <span className="text-xs text-gray-400">—</span>;
  }
  const cls = SEVERITY_STYLES[riskTier] ?? 'bg-gray-100 text-gray-600';
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium capitalize ${cls}`}>
      {riskTier}
    </span>
  );
}

const STATUS_LABELS: Record<ActionStatus, string> = {
  pending_approval: 'Pending approval',
  executed: 'Executed',
  denied: 'Denied',
  undone: 'Reverted',
};

const STATUS_STYLES: Record<ActionStatus, string> = {
  pending_approval: 'bg-amber-100 text-amber-700',
  executed: 'bg-green-100 text-green-700',
  denied: 'bg-gray-200 text-gray-700',
  undone: 'bg-gray-100 text-gray-500',
};

export function StatusBadge({ status }: { status: ActionStatus }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ${STATUS_STYLES[status]}`}>
      {STATUS_LABELS[status]}
    </span>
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
