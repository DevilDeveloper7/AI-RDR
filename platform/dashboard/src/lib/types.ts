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
  source?: string;
  // ml_detection (task "human-feedback training loop") - the full
  // feature vector, present only for ML-anomaly-sourced triggers.
  ml_detection?: Record<string, unknown>;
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
