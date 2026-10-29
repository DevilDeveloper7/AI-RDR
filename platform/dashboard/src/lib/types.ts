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

export type ActionStatus = 'pending_approval' | 'executed' | 'denied' | 'undone';

export interface ActionResult {
  action: string;
  status: string;
  reversible: boolean | null;
  detail?: Record<string, unknown>;
  target?: Record<string, unknown>;
  timestamp: string;
}

export interface Trigger {
  host?: string;
  entity?: string;
  risk_tier?: 'low' | 'medium' | 'high' | 'critical';
  signals?: string[];
  process_id?: number | null;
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
  [key: string]: unknown;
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
