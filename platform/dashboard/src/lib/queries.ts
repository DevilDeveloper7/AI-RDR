// TanStack Query hooks for every real route - task F0.2. Matches
// lumax-frontend's own queries.ts shape (queryClient + queryKeys +
// shared hooks live together in one file), scaled down: this scaffold
// pass wires the hooks real screens (F1.x) will consume, it doesn't
// build the screens themselves.
import { QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';

import { apiClient } from './apiClient';
import type {
  ActionRecord,
  AdminAllowList,
  AdminConfig,
  AdminUsersResponse,
  AlertExplanation,
  CreateHoneyFileRequest,
  DashboardSummary,
  DeleteHoneyFileRequest,
  Detection,
  ListActionsParams,
  ListActionsResponse,
  ListDetectionsParams,
  ListDetectionsResponse,
  ListPathPredictParams,
  ListPathPredictResponse,
  LoginResponse,
  MeResponse,
  HoneyFileEntry,
  HoneyFileListResponse,
  HostHealthResponse,
  StorageHealth,
  SystemHealth,
  ThreatIntelListResponse,
  ThreatIntelMatchesResponse,
} from './types';

export const queryClient = new QueryClient();

export const queryKeys = {
  me: ['me'] as const,
  actions: (params: ListActionsParams = {}) => ['actions', params] as const,
  detections: (params: ListDetectionsParams = {}) => ['detections', params] as const,
  adminAllowList: ['admin', 'allow-list'] as const,
  adminConfig: ['admin', 'config'] as const,
  adminUsers: ['admin', 'users'] as const,
  pathpredict: (params: ListPathPredictParams = {}) => ['pathpredict', params] as const,
};

function toQueryString(params: object): string {
  const entries = Object.entries(params as Record<string, unknown>).filter(
    ([, v]) => v !== undefined && v !== ''
  );
  if (entries.length === 0) return '';
  const search = new URLSearchParams();
  for (const [key, value] of entries) {
    search.set(key, String(value));
  }
  return `?${search.toString()}`;
}

// --- auth ---

export function useLogin() {
  return useMutation({
    mutationFn: (credentials: { username: string; password: string }) =>
      apiClient.post<LoginResponse>('/api/auth/login', credentials),
  });
}

export function useMe(enabled: boolean) {
  return useQuery({
    queryKey: queryKeys.me,
    queryFn: () => apiClient.get<MeResponse>('/api/auth/me'),
    enabled,
    retry: false,
  });
}

// --- actions ---

export function useActions(params: ListActionsParams = {}) {
  return useQuery({
    queryKey: queryKeys.actions(params),
    queryFn: () => apiClient.get<ListActionsResponse>(`/api/actions${toQueryString(params)}`),
  });
}

// GET /api/actions/<id> doesn't exist as its own route (task F1.3) -
// reuses the real "search" filter (substring match on action_id/entity/
// host) against the full list rather than adding a new backend endpoint
// for this frontend-only pass. search=<the exact action_id> is a safe,
// unambiguous substring match in practice (action_ids are sha256-derived
// hex strings - no action_id is ever a substring of a different one at
// this project's real ID length), and the exact-match filter below
// guards against it anyway.
export function useAction(actionId: string | undefined) {
  const query = useActions(actionId ? { search: actionId, limit: 5 } : {});
  const action = actionId ? query.data?.actions.find((a) => a.action_id === actionId) : undefined;
  return { ...query, data: action };
}

// GET /api/dashboard/summary (task B0.4/F1.2).
export function useDashboardSummary() {
  return useQuery({
    queryKey: ['dashboard-summary'] as const,
    queryFn: () => apiClient.get<DashboardSummary>('/api/dashboard/summary'),
  });
}

// GET /api/system/storage-health (SDD §9.3). 60s refetch - a storage
// panel doesn't need the same freshness as the live alert feed, and this
// keeps it from hammering the backend's own OpenSearch stats query on
// every render.
export function useStorageHealth() {
  return useQuery({
    queryKey: ['storage-health'] as const,
    queryFn: () => apiClient.get<StorageHealth>('/api/system/storage-health'),
    refetchInterval: 60_000,
  });
}

// GET /api/system/health (task B1.4/F1.7). 60s refetch, same reasoning as
// useStorageHealth above - integration status doesn't need live-feed
// freshness.
export function useSystemHealth() {
  return useQuery({
    queryKey: ['system-health'] as const,
    queryFn: () => apiClient.get<SystemHealth>('/api/system/health'),
    refetchInterval: 60_000,
  });
}

// GET /api/system/hosts - the Hosts screen (backend/host_health.py). 15s
// refetch, deliberately shorter than useSystemHealth's 60s above: this is
// the one panel whose entire point is catching a host going down
// promptly, not integration-status bookkeeping.
export function useHostHealth() {
  return useQuery({
    queryKey: ['host-health'] as const,
    queryFn: () => apiClient.get<HostHealthResponse>('/api/system/hosts'),
    refetchInterval: 15_000,
  });
}

// GET /api/threat-intel (task B1.2/F1.5).
export function useThreatIntel(params: { limit?: number; offset?: number } = {}) {
  return useQuery({
    queryKey: ['threat-intel', params] as const,
    queryFn: () => apiClient.get<ThreatIntelListResponse>(`/api/threat-intel${toQueryString(params)}`),
  });
}

// GET /api/threat-intel/matches (2026-12-04) - TI matches on real alerts.
export function useThreatIntelMatches(params: { limit?: number; offset?: number } = {}) {
  return useQuery({
    queryKey: ['threat-intel-matches', params] as const,
    queryFn: () => apiClient.get<ThreatIntelMatchesResponse>(`/api/threat-intel/matches${toQueryString(params)}`),
  });
}

// GET /api/honeyfiles (task B1.3/F1.6).
export function useHoneyFiles() {
  return useQuery({
    queryKey: ['honeyfiles'] as const,
    queryFn: () => apiClient.get<HoneyFileListResponse>('/api/honeyfiles'),
  });
}

// POST /api/honeyfiles (administrator-only - task "remote honeyfile
// creation", 2026-10-29). Invalidates the same ['honeyfiles'] key
// useHoneyFiles() reads, same convention as useApproveAction() etc. below.
export function useCreateHoneyFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateHoneyFileRequest) => apiClient.post<HoneyFileEntry>('/api/honeyfiles', body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['honeyfiles'] }),
  });
}

// PUT /api/honeyfiles (administrator-only) - overwrites an existing
// decoy's content, static or custom (see HoneyFileEntry's own `source`
// field for which that is).
export function useUpdateHoneyFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateHoneyFileRequest) => apiClient.put<HoneyFileEntry>('/api/honeyfiles', body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['honeyfiles'] }),
  });
}

// DELETE /api/honeyfiles (administrator-only) - only ever valid for a
// source="custom" entry; the backend rejects a static one.
export function useDeleteHoneyFile() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: DeleteHoneyFileRequest) => apiClient.delete<{ path: string; deleted: boolean }>('/api/honeyfiles', body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['honeyfiles'] }),
  });
}

// GET /api/alerts/<id>/explanation (task B1.5/F1.8). retry: false - an
// unknown action_id 404s and retrying won't change that, same reasoning
// useMe() above already applies to its own non-2xx case.
export function useAlertExplanation(actionId: string | undefined) {
  return useQuery({
    queryKey: ['alert-explanation', actionId] as const,
    queryFn: () => apiClient.get<AlertExplanation>(`/api/alerts/${actionId}/explanation`),
    enabled: !!actionId,
    retry: false,
  });
}

function useInvalidateActions() {
  const qc = useQueryClient();
  return () => qc.invalidateQueries({ queryKey: ['actions'] });
}

export function useApproveAction() {
  const invalidate = useInvalidateActions();
  return useMutation({
    mutationFn: (actionId: string) => apiClient.post<ActionRecord>(`/api/actions/${actionId}/approve`),
    onSuccess: invalidate,
  });
}

export function useDenyAction() {
  const invalidate = useInvalidateActions();
  return useMutation({
    mutationFn: ({ actionId, denialReason }: { actionId: string; denialReason?: string }) =>
      apiClient.post<ActionRecord>(`/api/actions/${actionId}/deny`, denialReason ? { denial_reason: denialReason } : {}),
    onSuccess: invalidate,
  });
}

export function useUndoAction() {
  const invalidate = useInvalidateActions();
  return useMutation({
    mutationFn: (actionId: string) => apiClient.post<ActionRecord>(`/api/actions/${actionId}/undo`),
    onSuccess: invalidate,
  });
}

// --- detections ---

export function useDetections(params: ListDetectionsParams = {}) {
  return useQuery({
    queryKey: queryKeys.detections(params),
    queryFn: () => apiClient.get<ListDetectionsResponse>(`/api/detections${toQueryString(params)}`),
  });
}

// --- System Control Panel (task-breakdown.md S5.7) ---
// Read-only GETs only - see ControlPanelPage.tsx's own note on why there
// is no corresponding create/update/delete mutation here.

export function useAdminAllowList() {
  return useQuery({
    queryKey: queryKeys.adminAllowList,
    queryFn: () => apiClient.get<AdminAllowList>('/api/admin/allow-list'),
  });
}

export function useAdminConfig() {
  return useQuery({
    queryKey: queryKeys.adminConfig,
    queryFn: () => apiClient.get<AdminConfig>('/api/admin/config'),
  });
}

export function useAdminUsers() {
  return useQuery({
    queryKey: queryKeys.adminUsers,
    queryFn: () => apiClient.get<AdminUsersResponse>('/api/admin/users'),
  });
}

// --- pathpredict ---

// GET /api/pathpredict (Live Event Stream's "PRED" lane, §5.6).
export function usePathPredict(params: ListPathPredictParams = {}) {
  return useQuery({
    queryKey: queryKeys.pathpredict(params),
    queryFn: () => apiClient.get<ListPathPredictResponse>(`/api/pathpredict${toQueryString(params)}`),
  });
}

export type { Detection, ActionRecord };
