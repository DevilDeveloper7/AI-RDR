// Live Event Stream (§5.6) - the "rolling multiplexed feed across
// pipeline stages (DECEPT/ML/INTEL/FUSE/PRED/RESP/COLLECT)" the design
// calls for. A pure derivation over three real, already-fetched feeds -
// GET /api/detections, GET /api/actions, GET /api/pathpredict - never a
// second event bus (the SSE stream at /api/events/stream stays exactly
// what it already is: a cache-invalidation nudge, see
// useAIRDREventStream.ts). Every row here traces to a real field on a
// real record from one of those three endpoints; a stage with nothing to
// show in this deployment (e.g. no M2 opinions ever attached) simply
// contributes no rows, never a placeholder.
import { strongestContainment } from './containment';
import type { ActionRecord, Detection, PathPredictEntry } from './types';

export type EventStage = 'DECEPT' | 'ML' | 'INTEL' | 'FUSE' | 'PRED' | 'RESP' | 'COLLECT';

export interface EventStreamRow {
  id: string;
  stage: EventStage;
  host: string;
  timestamp: string;
  description: string;
  // Join key back to AlertsPage.tsx's own "Detection ID" column (same
  // value, same id) - only set on the ML row that actually carries the
  // score and the FUSE row it was fused into, since those are the only
  // two stages a detection_id round-trips through. Lets a click on that
  // column jump straight to the matching row here instead of just the
  // page.
  detectionId?: string;
}

// COLLECT vs RESP step-name split, confirmed directly against the real
// PlaybookStep action_name strings in backend/playbooks.py/actions.py -
// "backup_file" is NOT one of them (it exists only as a HostController
// ABC method, never an actual PlaybookStep in any of the 4 real
// playbooks today) - do not add it here without re-confirming it's
// actually wired into a playbook.
const COLLECT_STEPS = new Set(['snapshot_target', 'quarantine_file', 'lock_directory']);
// freeze_process (task "automated process containment", 2026-11-16) added
// here, not to COLLECT_STEPS - it's a containment/response action on the
// offending process, same category as terminate_process, not evidence
// collection. Appears on the fast-path PB-FAST-CONTAIN record's own RESP
// row (backend/arm.py's _fast_contain_process()) alongside the ordinary
// PB-01/PB-03 one for the same incident.
const RESP_STEPS = new Set([
  'isolate_host',
  'terminate_process',
  'freeze_process',
  'block_ip_hash',
  'update_policy',
  'notify_and_open_case',
]);

const STEP_LABELS: Record<string, string> = {
  snapshot_target: 'Snapshot target',
  quarantine_file: 'Quarantine file',
  lock_directory: 'Lock directory',
  isolate_host: 'Isolate host',
  terminate_process: 'Terminate process',
  freeze_process: 'Freeze process',
  block_ip_hash: 'Block IP/hash',
  update_policy: 'Update policy',
  notify_and_open_case: 'Notify & open case',
};

function stepLabel(action: string): string {
  return STEP_LABELS[action] ?? action;
}

// 'logged' added 2026-11-19 (real gap found live): a low-risk trigger
// gets status: "logged" from backend/arm.py (no playbook, passive
// monitoring only) - this map didn't have an entry for it, so
// STATUS_LABELS[status] evaluated to `undefined`, rendering as the
// literal string "undefined" in this row's description (mirrors the
// same missing-case bug in components/Badges.tsx's own STATUS_LABELS).
const STATUS_LABELS: Record<ActionRecord['status'], string> = {
  pending_approval: 'awaiting approval',
  executed: 'executed',
  denied: 'denied',
  undone: 'reverted',
  logged: 'logged (monitoring only)',
};

// 2026-12-04: the alert's own playbook status says nothing about the
// process when a separate containment case (PB-FAST-FREEZE / FAST-CONTAIN)
// already froze or killed it - say so on the same row.
function containmentSuffix(a: ActionRecord): string {
  const c = strongestContainment(a.related_containment);
  if (c) return ` · process ${c.state} by ${c.playbook_id} case ${c.action_id.slice(0, 10)}`;
  if (a.fast_containment?.withheld) return ' · fast kill withheld (no quorum)';
  return '';
}

function fmtScore(n: number | null | undefined): string {
  return typeof n === 'number' ? n.toFixed(2) : '?';
}

export function buildEventStreamRows(
  detections: Detection[],
  actions: ActionRecord[],
  predictions: PathPredictEntry[]
): EventStreamRow[] {
  const rows: EventStreamRow[] = [];

  for (const d of detections) {
    const ts = d['@timestamp'];
    if (!ts) continue; // no absolute time to sort by - see Detection.window_index's own docstring
    const host = d.host_id;
    // detection_id (real gap found live, 2026-11-15): appended to the
    // description, not just the row's own synthetic `id` above - an
    // operator reading this feed needs to SEE a value they can match
    // against the FUSE row's own "detection ..." suffix below (and
    // against the Response screen's "Detection" field), not dig into
    // devtools for it. Truncated the same way action_id already is
    // elsewhere in this dashboard (AlertsPage.tsx/ResponsePage.tsx -
    // `.slice(0, 10)`). Absent for a detection written before this field
    // existed (Detection.detection_id's own docstring).
    const detectionRef = d.detection_id ? ` [detection ${d.detection_id.slice(0, 10)}]` : '';
    rows.push({
      id: `ml-${host}-${d.process_id ?? 'none'}-${d.window_index}-${ts}`,
      stage: 'ML',
      host,
      timestamp: ts,
      description: `Scoring window: ${d.predicted_label} (score ${fmtScore(d.anomaly_score)})${detectionRef}`,
      detectionId: d.detection_id,
    });
    // M2's own parallel opinion (task m2-integration) - a second,
    // clearly-labeled row, never merged into the row above: it's a
    // second model's second opinion, display-only, never this project's
    // own production score.
    if (d.m2) {
      const m2 = d.m2 as Record<string, unknown>;
      rows.push({
        id: `ml-m2-${host}-${d.process_id ?? 'none'}-${d.window_index}-${ts}`,
        stage: 'ML',
        host,
        timestamp: ts,
        description: `M2 second opinion: ${String(m2.prediction ?? '?')} (p=${fmtScore(m2.ransomware_probability as number | undefined)})`,
      });
    }
  }

  for (const a of actions) {
    const host = a.host;
    const t = a.trigger;
    const triggerTs = a.trigger_timestamp || a.created_at;

    if (t.honeyfile_triggered || (t.signals ?? []).includes('honeyfile')) {
      rows.push({
        id: `decept-${a.action_id}`,
        stage: 'DECEPT',
        host,
        timestamp: triggerTs,
        description: `Honey-file touched: ${t.file_path ?? '(path not recorded)'}`,
      });
    }

    if (t.indicator) {
      rows.push({
        id: `intel-${a.action_id}`,
        stage: 'INTEL',
        host,
        timestamp: triggerTs,
        description: `Threat-intel match: ${t.indicator}`,
      });
    }

    // FUSE: the honeyfile-correlation verdict (MR !87) when present,
    // otherwise the pre-existing 4-tier risk_tier fuse() already produces
    // for the ML/threat-intel path - both are real FUSE-stage outputs,
    // never both shown for the same trigger (detection_model only ever
    // exists on a honeyfile_triggered trigger, see arm.py's own wiring).
    if (t.detection_model) {
      rows.push({
        id: `fuse-dm-${a.action_id}`,
        stage: 'FUSE',
        host,
        timestamp: triggerTs,
        description: `Correlation: ${t.detection_model.correlation.outcome} -> tier ${t.detection_model.tier}`,
      });
    } else if (t.risk_tier) {
      // detection_id suffix matches the ML row's own "[detection ...]"
      // tag above (same id, same truncation) - lets an operator trace
      // this severity back to the exact scoring window that produced it.
      // Absent for a trigger with no ml_detection at all (shouldn't
      // happen on this non-honeyfile branch, but never assumed).
      const fuseDetectionId = t.ml_detection?.detection_id ?? t.detection_id;
      const detectionRef = fuseDetectionId ? ` [detection ${fuseDetectionId.slice(0, 10)}]` : '';
      rows.push({
        id: `fuse-${a.action_id}`,
        stage: 'FUSE',
        host,
        timestamp: triggerTs,
        description: `Fused risk tier: ${t.risk_tier}${detectionRef}`,
        detectionId: fuseDetectionId,
      });
    }

    // RESP: the action record's own lifecycle (one row per action,
    // regardless of how many steps it has).
    rows.push({
      id: `resp-${a.action_id}`,
      stage: 'RESP',
      host,
      timestamp: a.created_at,
      description: `${a.playbook_name} ${STATUS_LABELS[a.status]}${containmentSuffix(a)}`,
    });

    // Per-step rows, split RESP (containment/response actions) vs
    // COLLECT (evidence/containment-adjacent collection) by the real
    // action_name strings above.
    for (const r of a.results ?? []) {
      if (COLLECT_STEPS.has(r.action)) {
        rows.push({
          id: `collect-${a.action_id}-${r.action}-${r.timestamp}`,
          stage: 'COLLECT',
          host,
          timestamp: r.timestamp,
          description: `${stepLabel(r.action)} (${r.status})`,
        });
      } else if (RESP_STEPS.has(r.action)) {
        rows.push({
          id: `resp-step-${a.action_id}-${r.action}-${r.timestamp}`,
          stage: 'RESP',
          host,
          timestamp: r.timestamp,
          description: `${stepLabel(r.action)} (${r.status})`,
        });
      }
    }
  }

  for (const p of predictions) {
    const top = p.targets[0];
    rows.push({
      id: `pred-${p.host_id}-${p.process_id ?? 'none'}-${p['@timestamp']}`,
      stage: 'PRED',
      host: p.host_id,
      timestamp: p['@timestamp'],
      description: top
        ? `PathPredict: next likely target ${top.path} (${top.riskPct}% risk, ETA ${top.eta}s)`
        : 'PathPredict: no targets predicted',
    });
  }

  rows.sort((a, b) => (a.timestamp < b.timestamp ? 1 : a.timestamp > b.timestamp ? -1 : 0));
  return rows;
}
