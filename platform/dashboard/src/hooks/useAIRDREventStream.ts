// Realtime SSE hook - task F0.3. Adapted directly from
// ~/Lumax-project/lumax-frontend/src/hooks/useConversationSSE.ts's own
// pattern (same fetch()-based manual SSE parsing - native EventSource
// cannot set the Authorization header this endpoint requires - and the
// same exponential-backoff reconnect shape), pointed at this backend's
// own GET /api/events/stream instead.
//
// Wire contract (agreed with the backend fork building B0.3 in parallel,
// from the same spec - do not deviate from either side without updating
// both): each frame is `data: <json>\n\n` where <json> is
// {"type": "action_created"|"action_updated", "action_id": "<id>"}. No
// `event:` line - type lives inside the JSON body. The backend sends
// periodic `: keep-alive\n\n` comment lines roughly every 15s - this
// parser already tolerates them correctly with no special-casing
// needed: a line starting with ":" matches none of the branches below
// (not "event:", not "data:", not blank), so it's silently skipped,
// exactly like Lumax's own parser already does.
//
// Deliberately minimal: this hook holds the connection open and
// invalidates the relevant TanStack Query cache key on each event - it
// never tries to merge the event's own tiny payload into cached data,
// and has no UI of its own. Mount it once near the app root (see
// App.tsx), not per-screen.
import { useCallback, useEffect, useRef, useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';

import { API_BASE_URL, getStoredToken } from '../lib/apiClient';

const MIN_BACKOFF_MS = 1_000;
const MAX_BACKOFF_MS = 30_000;

interface AirdrStreamEvent {
  type: 'action_created' | 'action_updated';
  action_id: string;
}

class SseServerError extends Error {
  constructor(public readonly status: number) {
    super(`SSE connection failed with status ${status}`);
  }
}

async function connectSSE(onEvent: (data: AirdrStreamEvent) => void, signal: AbortSignal): Promise<void> {
  const token = getStoredToken();
  const response = await fetch(`${API_BASE_URL}/api/events/stream`, {
    headers: token ? { Authorization: `Bearer ${token}` } : undefined,
    signal,
  });

  if (!response.ok || !response.body) {
    throw new SseServerError(response.status);
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let dataLines: string[] = [];

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split('\n');
    buffer = lines.pop() ?? '';

    for (const line of lines) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trim());
      } else if (line.trim() === '') {
        if (dataLines.length > 0) {
          const raw = dataLines.join('');
          try {
            onEvent(JSON.parse(raw) as AirdrStreamEvent);
          } catch {
            console.warn('[AIRDR SSE] failed to parse frame:', raw);
          }
        }
        dataLines = [];
      }
      // Any other line (e.g. ": keep-alive") is silently ignored.
    }
  }
}

export function useAIRDREventStream(enabled: boolean): { connected: boolean } {
  const [connected, setConnected] = useState(false);
  const queryClient = useQueryClient();

  const handleEventRef = useRef((event: AirdrStreamEvent) => {
    void event;
  });
  handleEventRef.current = (event: AirdrStreamEvent) => {
    void queryClient.invalidateQueries({ queryKey: ['actions'] });
    // A detection-sourced action always has a matching detection too -
    // invalidate both, the cheap/simple choice for a scaffold-level
    // hook (a real F1.x screen could narrow this later).
    void queryClient.invalidateQueries({ queryKey: ['detections'] });
    // task F1.2 - an action_created/action_updated event can change
    // active_alerts_count/critical_alerts_count too (e.g. a new
    // pending_approval, or one just getting approved/denied).
    void queryClient.invalidateQueries({ queryKey: ['dashboard-summary'] });
    // Live Event Stream (§5.6) - an action_created/action_updated event
    // can correspond to a new PathPredict prediction on the same
    // incident (irdp/pipeline.py's run_once() advances both together) -
    // invalidate it too, same "cheap/simple for a scaffold-level hook"
    // reasoning as the detections invalidation above.
    void queryClient.invalidateQueries({ queryKey: ['pathpredict'] });
    void event;
  };

  const connect = useCallback(async (signal: AbortSignal) => {
    let backoff = MIN_BACKOFF_MS;

    while (!signal.aborted) {
      try {
        setConnected(true);
        await connectSSE((data) => handleEventRef.current(data), signal);
        backoff = MIN_BACKOFF_MS;
      } catch (err: unknown) {
        if (signal.aborted) break;
        setConnected(false);
        if (err instanceof SseServerError) {
          const { status } = err;
          if (status >= 500 || (status >= 400 && status !== 401 && status !== 429)) {
            console.warn(`[AIRDR SSE] server returned ${status} - disabling real-time updates until next page load.`);
            break;
          }
        }
        await new Promise<void>((resolve) => {
          const t = setTimeout(resolve, backoff);
          signal.addEventListener('abort', () => {
            clearTimeout(t);
            resolve();
          });
        });
        backoff = Math.min(backoff * 2, MAX_BACKOFF_MS);
      } finally {
        if (!signal.aborted) setConnected(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return;
    }

    const controller = new AbortController();
    connect(controller.signal);

    return () => {
      controller.abort();
      setConnected(false);
    };
  }, [enabled, connect]);

  return { connected };
}
