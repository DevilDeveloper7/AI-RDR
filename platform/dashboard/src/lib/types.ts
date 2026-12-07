// Types for the real backend/app.py routes (confirmed by reading that
// file directly, 2026-10-15 - not assumed from any doc, which may lag
// the real code). Field names match the wire shape exactly (snake_case,
// not converted) - this backend has no camelCase convention anywhere,
// unlike lumax-frontend's own apiClient.ts, so there's nothing to convert.

export type Role = 'analyst' | 'administrator';

export interface LoginResponse {
  token: string;
  username: string;
  role: Role;
}

export interface MeResponse {
  username: string;
  role: Role;
}

export type ActionStatus = 'pending_approval' | 'executed' | 'denied' | 'undone' | 'logged';

export interface ActionResult {
  action: string;
  status: string;
  reversible: boolean | null;
  detail?: Record<string, unknown>;
  target?: Record<string, unknown>;
  timestamp: string;
}

// trigger.detection_model (MR !87, "wire-honeyfile-into-fusion") - the
// Final Detection Architecture doc's additive correlation verdict,
// present only for a honeyfile_triggered=true trigger (backend/arm.py's
// ARM._honeyfile_detection_model()). Mirrors
// backend.risk_fusion.DetectionModelVerdict's own dict-shaped return
// exactly (tier/containment_eligible/note/correlation), not the doc's
// proposed 3-tier replacement for the existing 4-tier risk_tier field -
// both fields coexist on the same trigger, deliberately (see that
// module's own docstring for why neither replaces the other yet).
export interface HoneyFileCorrelation {
  outcome: 'confirmed_same_process' | 'possible_link' | 'no_link';
  note: string;
}

export interface DetectionModel {
  tier: 'normal' | 'suspicious' | 'high_risk';
  containment_eligible: boolean;
  note: string;
  correlation: HoneyFileCorrelation;
}

export interface Trigger {
  host?: string;
  entity?: string;
  risk_tier?: 'low' | 'medium' | 'high' | 'critical';
  signals?: string[];
  process_id?: number | null;
  // process_name (2026-12-01 fix) - real gap found live: a honeyfile_
  // triggered alert from M3 (ansible-devops-staff's run_m3_watcher.py) has
  // no ml_detection at all (it was never ML-scored), so Badges.tsx's
  // ProcessActivityCell rendered "Not captured" for EVERY honeyfile touch
  // even when M3 had already correlated a real PID/exe via Falco - process_
  // id showed correctly (it was already top-level) but the name never did,
  // since ProcessActivityCell only ever read ml_detection.process_name.
  // Backend now also sets this top-level field when available (both
  // run_m3_watcher.py's post_to_arm() and ml_pipeline/faust_app/app.py's
  // _build_trigger_payload()); ProcessActivityCell falls back to it.
  process_name?: string | null;
  // detection_id (real gap found live, 2026-11-15) - same id as
  // ml_detection.detection_id below and the live event stream's own
  // Detection.detection_id; see that field's own comment. Present for
  // ML-anomaly-sourced triggers, same condition as ml_detection itself.
  detection_id?: string;
  indicator?: string;
  honeyfile_triggered?: boolean;
  // The touched decoy's real path, for honeyfile_triggered=true triggers
  // (backend/playbooks.py's trigger.get("file_path")) - not a Honey
  // Files-screen field, but how to cross-reference /api/actions for
  // trigger history against the known paths GET /api/honeyfiles lists.
  file_path?: string;
  source?: string;
  // ml_detection (task "human-feedback training loop") - the full
  // feature vector, present only for ML-anomaly-sourced triggers.
  ml_detection?: Detection;
  detection_model?: DetectionModel;
  [key: string]: unknown;
}

// corroborated_by (task "fast-path freeze", 2026-12-02) - stamped on a
// PB-FAST-FREEZE record's own corroboration_status=="confirmed" case, the
// later, slower trigger that actually confirmed it (backend/arm.py's
// ARM._confirm_fast_freeze()).
export interface CorroboratedBy {
  entity?: string;
  risk_tier?: string;
  detection_id?: string;
}

// related_containment (2026-12-04) - the PB-FAST-FREEZE / PB-FAST-CONTAIN
// records that acted on this alert's process (same host + PID, close in
// time), added by GET /api/actions (backend/arm.py related_containment()).
// An ML or threat-intel alert and the containment of its process are
// separate records: without this the alert read "nothing has run" while the
// process was already frozen or terminated by the case (run 11, PID 4011).
export type ContainmentState = 'frozen' | 'terminated' | 'released' | 'failed';

export interface RelatedContainment {
  action_id: string;
  playbook_id: string;
  playbook_name?: string;
  state: ContainmentState;
  status: ActionStatus;
  corroboration_status?: 'pending' | 'confirmed' | 'cleared_no_corroboration' | null;
  created_at?: string;
  confirmed_at?: string | null;
  results: Array<{ action: string; status: string; timestamp?: string; origin?: string | null }>;
}

// fast_containment (2026-12-03, quorum !151) - set on a PB-01/03/04 alert
// whose automatic fast kill was held back because fewer than 2 independent
// signal groups (one of them ML or threat intel) agreed.
export interface FastContainment {
  withheld: boolean;
  reason: string;
  groups?: string[];
}

export interface ActionRecord {
  action_id: string;
  playbook_id: string;
  playbook_name: string;
  entity: string;
  host: string;
  trigger: Trigger;
  trigger_timestamp: string;
  created_at: string;
  status: ActionStatus;
  results: ActionResult[];
  allow_listed: boolean;
  human_decision?: 'approved' | 'denied';
  denial_reason?: string;
  denied_at?: string;
  executed_at?: string;
  // Who made the decision: the signed-in username, or "system" for ARM itself.
  approved_by?: string;
  denied_by?: string;
  undone_by?: string;
  undone_at?: string;
  // Task "fast-path freeze" (2026-12-02) - present ONLY on PB-FAST-FREEZE
  // records (backend/arm.py's ARM.handle_fast_freeze_signal()/
  // _confirm_fast_freeze()/sweep_expired_fast_freezes()). `status` itself
  // stays "executed" for the whole lifecycle of one of these records - on
  // purpose, so the existing approve/deny/undo state machine (and this
  // file's own ActionStatus vocabulary above) never has to change - these
  // additional fields are what actually distinguish "frozen, still
  // verifying" from "resolved" for display. See components/Badges.tsx's
  // own ResponseStateBadge, the real consumer of all 5 of these.
  pending_corroboration?: boolean;
  corroboration_status?: 'pending' | 'confirmed' | 'cleared_no_corroboration';
  corroboration_deadline?: string;
  confirmed_at?: string;
  cleared_at?: string;
  corroborated_by?: CorroboratedBy;
  related_containment?: RelatedContainment[];
  fast_containment?: FastContainment;
}

export interface ListActionsParams {
  status?: ActionStatus;
  risk_tier?: string;
  signal?: string;
  host?: string;
  since?: string;
  until?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface ListActionsResponse {
  actions: ActionRecord[];
  total: number;
}

export interface Detection {
  '@timestamp'?: string;
  // detection_id (real gap found live, 2026-11-15): stamped onto every
  // detection at write time (backend/irdp/pipeline.py), so the live
  // event stream and the Alerts/Response screens can show the same id
  // and let an operator join a displayed severity back to the exact
  // detection/score that produced it. Absent, not null, matching
  // process_name/user_id's own convention just below - older documents
  // written before this field existed won't have it.
  detection_id?: string;
  model_version: string;
  feature_window_seconds: number;
  encryption_rate: number | null;
  anomaly_score: number;
  predicted_label: 'ransomware' | 'benign';
  confidence_level: string;
  host_id: string;
  process_id: number | null;
  window_index: number;
  file_mod_rate: number | null;
  n_events: number;
  write_read_ratio: number | null;
  rename_rate: number | null;
  unique_extensions_touched: number;
  event_mask: number;
  entropy_score: number | null;
  m2?: Record<string, unknown>;
  // process_name/user_id (real dashboard attribution gap, found live
  // 2026-10-29): the real exe/auid off the underlying auditd record, when
  // the window's raw events carried that detail (backend/ml_scoring.py's
  // build_live_windows()) - absent, not null, when no raw event in the
  // window had it (e.g. a Wazuh auth-log-sourced alert with no auditd
  // detail at all).
  process_name?: string;
  user_id?: string;
  // window_start_at (real gap found 2026-11-07, user-reported): the real
  // auditd/Wazuh timestamp of this window's EARLIEST observed event - the
  // honest proxy for "when this activity actually started" on the target,
  // distinct from ActionRecord.created_at (when ARM processed the
  // trigger, which can lag the real activity by up to IRDP's poll
  // interval). Deliberately NOT called "process start time": auditd
  // carries no such field (see backend/ml_scoring.py's
  // _first_identity_by_window docstring) - naming it that would be
  // fabricating a field this pipeline doesn't actually capture. Absent,
  // not null, under the same conditions as process_name/user_id above.
  window_start_at?: string;
  // label_override_reason/raw_model_anomaly_score (post-model sanity
  // gate, same incident): present only when score_windows() overrode a
  // "ransomware" verdict to "benign" because the window had zero real
  // file-behavior signal - raw_model_anomaly_score is the real,
  // pre-override model output, kept for audit; predicted_label/
  // anomaly_score above are already the overridden values.
  label_override_reason?: string;
  raw_model_anomaly_score?: number;
  // Same dynamic-key-lookup need Trigger's own index signature serves
  // (ResponsePage.tsx iterates FEATURE_ORDER and indexes this object by
  // each feature name as a plain string).
  [key: string]: unknown;
}

export interface ListDetectionsParams {
  limit?: number;
  before?: string;
  host_id?: string;
}

export interface ListDetectionsResponse {
  detections: Detection[];
}

export interface ApiError {
  error: string;
}

// GET /api/dashboard/summary (task B0.4) - deliberately only these two
// fields; honeyfile-status/hosts-monitored are genuinely absent from the
// real response (no backend data source yet), never present as null/0.
export interface DashboardSummary {
  active_alerts_count: number;
  critical_alerts_count: number;
}

// GET /api/system/storage-health (SDD §9.3 - real gap found during the
// capacity/load test, 2026-10-22, planning/capacity-load-test-spec.md).
// used_bytes/percent_used are null (status="unknown") when the backend's
// own STORAGE_HEALTH_OPENSEARCH_* credential isn't configured - never a
// fabricated 0%.
export interface StorageHealth {
  used_bytes: number | null;
  target_bytes: number;
  percent_used: number | null;
  status: 'ok' | 'warning' | 'critical' | 'unknown';
}

// GET /api/system/health (task B1.4 - Integrations screen). Every field
// is a real, live-checked status - see backend/system_health.py's module
// docstring for exactly what each one checks and why no new credential
// was needed for any of them.
export interface SystemHealth {
  opensearch: string; // "green" | "yellow" | "red" | "unreachable" | "unknown"
  airdr_m2_service: string; // raw `systemctl is-active` output, or "unknown"
  airdr_flask_service: string; // always "active" - this process answered
  virustotal_api_key_configured: boolean;
  pathpredict_wired: boolean;
  // 2026-12-04 (backend/pipeline_health.py): the live Falco -> Kafka ->
  // Faust -> ARM path, and what it replaced. Optional so an older backend
  // still renders.
  components?: PipelineComponent[];
  retired?: RetiredComponent[];
}

export interface PipelineComponent {
  id: string;
  name: string;
  runs_on: string;
  // active | stale | reachable | unreachable | enabled | disabled | unknown
  status: string;
  detail: string;
  mode?: string;
}

export interface RetiredComponent {
  name: string;
  retired: string;
  note: string;
}

// GET /api/system/hosts - the Hosts screen. Real TCP-reachability per
// known airdr-*/Proxmox host - see backend/host_health.py's module
// docstring for exactly what port/channel each one is checked on, and
// its one disclosed blind spot (airdr-detect/pve-node-1 itself going
// down can't be self-reported - this needs an external watcher).
// "isolated" (added 2026-11-11, backend/host_isolation.py) - a reachability
// probe that failed, but the backend positively confirmed (via the Proxmox
// API, never a guess) that the VM is running AND deliberately firewalled -
// Track B's pre-detonation lockdown, not an outage. Only ever set when both
// facts are confirmed; otherwise stays "unreachable" exactly as before.
export interface HostHealthEntry {
  id: string;
  label: string;
  kind: 'vm' | 'proxmox-node';
  ip: string;
  role: string;
  status: 'reachable' | 'unreachable' | 'isolated' | 'unknown';
  checked_via: string;
  latency_ms: number | null;
  // Independent of `status` above - ARM's own isolate_host action
  // deliberately keeps SSH open (the "quarantine bridge"), so an
  // ARM-isolated host still reports status "reachable". Set to the
  // action_id of the still-in-effect isolate_host action when one
  // exists, null otherwise - the join key for a "release" control.
  arm_isolation_action_id: string | null;
}

export interface HostHealthResponse {
  hosts: HostHealthEntry[];
}

// GET /api/threat-intel (task B1.2 - Threat Intelligence screen). Real
// cached VirusTotal/local-fallback lookups (backend/risk_fusion.py's
// OpenSearchThreatIntelCache) - reputation_tier is a disclosed threshold
// mapping over the real xforce_score vendor-detection count, not a
// fabricated field; see reputation_tier()'s own docstring.
export interface ThreatIntelEntry {
  ioc_type: string | null;
  ioc_value: string | null;
  matched: boolean;
  indicator: string | null;
  source: string | null;
  xforce_score: number | null;
  malware_family: string | null;
  threat_category: string | null;
  lookup_status: string | null;
  cache_expiry: string | null;
  reputation_tier: 'malicious' | 'suspicious' | 'clean' | 'unknown';
}

export interface ThreatIntelListResponse {
  items: ThreatIntelEntry[];
  total: number;
}

// GET /api/honeyfiles (task B1.3 - Honey Files screen). present=null
// means "couldn't check" (no SSH access) - never fabricated as true/false.
// Trigger history is NOT here - see Trigger's own file_path field (from
// GET /api/actions) for that. deployed_at (task "remote honeyfile
// creation", 2026-10-29) is the real IaC-commit date for the 7 static
// decoys (identical for all 7 - they were declared in one playbook run)
// or the real creation timestamp for one created via POST /api/honeyfiles.
// source (same task, extended same day with update/delete) tells an
// Ansible-declared decoy ("static") apart from one this dashboard can
// actually delete ("custom") - see backend/honeyfiles.py's module
// docstring for why a static one can never be deleted through this API.
export interface HoneyFileEntry {
  path: string;
  present: boolean | null;
  deployed_at: string;
  source: 'static' | 'custom';
}

export interface HoneyFileListResponse {
  honeyfiles: HoneyFileEntry[];
}

// POST/PUT /api/honeyfiles (administrator-only - task "remote honeyfile
// creation", 2026-10-29). Mirrors HoneyFileEntry's shape minus the
// present=null case: a successful create/update is always present=true.
export interface CreateHoneyFileRequest {
  path: string;
  content?: string;
}

// DELETE /api/honeyfiles - only ever valid for a source="custom" entry.
export interface DeleteHoneyFileRequest {
  path: string;
}

// GET /api/alerts/<id>/explanation (task B1.5 - SHAP Explanation screen).
// Real attribution over the real RF+XGBoost ensemble
// (backend/shap_explain.py) - available=false (never a fabricated
// explanation) for a real action with no ML-sourced trigger.
export interface ShapContribution {
  feature: string;
  label: string;
  value: number | null;
  shap_value: number;
  direction: 'toward_ransomware' | 'toward_benign';
}

export interface AlertExplanation {
  action_id: string;
  available: boolean;
  model?: string;
  ransomware_probability?: number;
  threshold?: number;
  base_value?: number;
  contributions?: ShapContribution[];
  explanation_line?: string;
}

// System Control Panel (task-breakdown.md S5.7) - GET /api/admin/*.
// Read-only: see ControlPanelPage.tsx's own note on why there is no
// create/update/delete here.

export interface AdminAllowList {
  hosts: string[];
}

export interface AdminConfig {
  ml_anomaly_threshold: number;
  allow_single_signal_containment: boolean;
  honeyfile_correlation_window_seconds: number;
}

export interface AdminUser {
  username: string;
  role: Role;
}

export interface AdminUsersResponse {
  users: AdminUser[];
}

// GET /api/pathpredict (Live Event Stream's "PRED" lane, §5.6 - the first
// read exposure for PathPredict's own output). One current-state document
// per (host_id, process_id) incident, overwritten every poll - see
// backend/pathpredict.py's PathPredictReader docstring for why there is
// no `before` cursor here unlike ListDetectionsParams. target shape
// mirrors build_prediction()'s real {lead, topk, targets} contract
// exactly (backend/pathpredict.py), not invented.
export interface PathPredictTarget {
  path: string;
  riskPct: number;
  conf: number;
  eta: number;
  state: string;
}

export interface PathPredictEntry {
  '@timestamp': string;
  host_id: string;
  process_id: number | null;
  lead: number;
  topk: number;
  targets: PathPredictTarget[];
}

export interface ListPathPredictParams {
  limit?: number;
  host_id?: string;
}

export interface ListPathPredictResponse {
  predictions: PathPredictEntry[];
}

// GET /api/threat-intel/matches (2026-12-04, backend/threat_intel_matches.py)
// - threat-intel matches on real ARM alerts. details_recorded=false means
// the alert predates provider capture: only the indicator is known.
export interface ThreatIntelServiceHit {
  status?: string;
  signature?: string | null;
  file_type?: string | null;
  first_seen?: string | null;
  ioc_count?: number | null;
  confidence_level?: number | null;
  url_count?: number | null;
  urls_online?: number | null;
  note?: string | null;
}

export interface ThreatIntelProviderAnswer extends ThreatIntelServiceHit {
  provider: string;
  score?: number | null;
  tags?: string[];
  error?: string | null;
  services?: Record<string, ThreatIntelServiceHit>;
}

export interface ThreatIntelMatch {
  alert_id: string;
  playbook_id: string;
  playbook_name?: string;
  status: ActionStatus;
  created_at?: string;
  host: string;
  process_id?: number | null;
  process_name?: string | null;
  risk_tier?: string;
  signals: string[];
  detection_id?: string | null;
  indicator?: string | null;
  indicator_type?: string | null;
  source?: string | null;
  details_recorded: boolean;
  mock: boolean | null;
  verdict?: string | null;
  score?: number | null;
  sources: string[];
  tags: string[];
  enriched_at?: string | null;
  providers: ThreatIntelProviderAnswer[];
  links: Array<{ label: string; url: string }>;
}

export interface ThreatIntelMatchesResponse {
  matches: ThreatIntelMatch[];
  total: number;
}

