// Human-readable playbook descriptions and execution-step labels for
// ResponsePage.tsx (task: two real users independently confused by what a
// playbook actually DOES - "Suspicious Behaviour / Executed" alone told
// them nothing). Built directly from backend/playbooks.py's own
// `_pbNN_steps()` sequences (read 2026-10-29, not recalled from memory or
// any doc, which may lag the real code) - see each description's comment
// for the exact step list it maps to.
//
// Keyed by the playbook's real `id` field (PB-01..PB-04 -
// ActionRecord.playbook_id in lib/types.ts), not playbook_name, since
// that's the stable key backend/playbooks.py's own PLAYBOOKS dict uses -
// playbook_name is a display label, not a lookup key.
export const PLAYBOOK_DESCRIPTIONS: Record<string, string> = {
  // _pb01_steps: isolate_host -> [terminate_process] -> [lock_directory]* ->
  // snapshot_target -> [block_ip_hash] -> notify_and_open_case.
  'PB-01':
    'Isolates the host, kills the malicious process, locks and snapshots the targeted files, blocks the source IP/hash, and opens a critical case for an analyst.',
  // _pb02_steps: snapshot_target -> update_policy (throttles, does not kill,
  // the process) -> notify_and_open_case. Deliberately lighter than PB-01 -
  // see playbooks.py's own docstring on why throttle != terminate here.
  'PB-02':
    'Backs up the targeted files, throttles (but does not kill) the suspicious process, and opens a case for an analyst to review - a lighter response for a not-yet-confirmed anomaly.',
  // _pb03_steps: [block_ip_hash] -> [quarantine_file] -> isolate_host ->
  // notify_and_open_case.
  'PB-03':
    'Blocks the malicious IP/hash, quarantines the offending file, isolates the host, and notifies an analyst - a known-bad indicator confirmed by threat intelligence.',
  // _pb04_steps: isolate_host -> notify_and_open_case. Just those two -
  // touching a honey file is deterministic, highest-confidence evidence.
  'PB-04':
    'Immediately isolates the host and opens a high-priority case for an analyst - touching a honey file is treated as confirmed malicious activity.',
  // backend/arm.py's _fast_contain_process() (task "automated process
  // containment", 2026-11-16) - a SEPARATE record from the main PB-01/
  // PB-03 one for the same incident, never looked up in
  // backend/playbooks.py's PLAYBOOKS dict (it builds its own 1-2-step
  // result list directly, not via a Playbook.build_steps() sequence).
  'PB-FAST-CONTAIN':
    'Automatically froze the offending process (or terminated it if freezing failed) before any human review - separate from, and faster than, the full containment playbook above, which still requires approval.',
};

export function playbookDescription(playbookId: string | undefined): string | undefined {
  return playbookId ? PLAYBOOK_DESCRIPTIONS[playbookId] : undefined;
}

// Maps each atomic action.py function name (the real, stable vocabulary
// backend/actions.py's step results use - see ActionResult.action in
// lib/types.ts) onto a plain-language label for an analyst, not the raw
// snake_case identifier.
export const ACTION_STEP_LABELS: Record<string, string> = {
  isolate_host: 'Host isolated',
  terminate_process: 'Process terminated',
  freeze_process: 'Process frozen',
  lock_directory: 'Directory locked',
  snapshot_target: 'Snapshot created',
  block_ip_hash: 'IP/hash blocked',
  quarantine_file: 'File quarantined',
  update_policy: 'Policy updated',
  notify_and_open_case: 'Case opened, analyst notified',
};

export function actionStepLabel(actionName: string): string {
  return ACTION_STEP_LABELS[actionName] ?? actionName;
}

// Generic "snake_case" -> "Title case" for whatever keys happen to be in a
// given step's `detail` - deliberately generic (not a per-action-type
// hardcoded shape) since detail's shape genuinely varies per action
// (snapshot_id, case_id, rule, error, ...).
export function humanizeDetailKey(key: string): string {
  return key
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
}
