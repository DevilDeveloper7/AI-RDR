// Live Event Stream (§5.6 - "rolling multiplexed feed across pipeline
// stages DECEPT/ML/INTEL/FUSE/PRED/RESP/COLLECT"). Reuses three existing
// reads (GET /api/detections, GET /api/actions, GET /api/pathpredict,
// the last one new - PathPredict had zero API exposure before this task)
// and the existing SSE invalidation nudge (useAIRDREventStream.ts,
// mounted once at AppShell) - never a second event bus, per the design's
// own explicit instruction. Each query also carries its own
// refetchInterval as a fallback: if the SSE connection drops, this page
// still updates on its own, just less promptly - never a dead page.
//
// Tone note: only 6 badge tones exist in this project's design language
// (crit/high/med/ok/info/gr) for 7 stages - DECEPT and the other
// high-severity lanes don't get a fully unique color each; the stage
// LABEL text is what's actually unique, tone is a secondary cue here,
// not the primary one.
import { useEffect, useMemo, useRef } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useSearchParams } from 'react-router-dom';

import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { Tag } from '../components/Badges';
import { apiClient } from '../lib/apiClient';
import { buildEventStreamRows, type EventStage } from '../lib/liveEventStream';
import { queryKeys } from '../lib/queries';
import type { ListActionsResponse, ListDetectionsResponse, ListPathPredictResponse } from '../lib/types';

type Tone = 'crit' | 'high' | 'med' | 'ok' | 'info' | 'gr';

const STAGE_TONE: Record<EventStage, Tone> = {
  DECEPT: 'crit',
  ML: 'info',
  INTEL: 'high',
  FUSE: 'med',
  PRED: 'ok',
  RESP: 'high',
  COLLECT: 'gr',
};

const FEED_LIMIT = 100;
// SSE already pushes an invalidation nudge on every real change
// (useAIRDREventStream.ts) - this interval is only the fallback poll for
// a dropped/reconnecting connection, same reasoning useHostHealth's own
// 15s interval gives for its purpose.
const FALLBACK_REFETCH_MS = 20_000;

// Same queryKeys/apiClient the shared hooks in queries.ts use (so the
// SSE invalidation nudge, which invalidates by bare ['actions']/
// ['detections']/['pathpredict'] key prefix, still reaches these cache
// entries exactly as it would via useActions()/useDetections()/
// usePathPredict()) - called directly here instead of through those
// shared hooks only to add refetchInterval, a per-page need the shared
// hooks don't expose and other pages calling them don't want forced on.
function useFeedWithFallbackPoll<T>(queryKey: readonly unknown[], path: string) {
  return useQuery({
    queryKey,
    queryFn: () => apiClient.get<T>(path),
    refetchInterval: FALLBACK_REFETCH_MS,
  });
}

export function LiveEventStreamPage() {
  // AlertsPage.tsx's "Detection ID" column links here with the FULL
  // (untruncated) detection_id as ?detection=... - matched against
  // buildEventStreamRows()'s own detectionId field (set only on the ML
  // row that carries the score and the FUSE row it fused into). Read
  // once; not kept in sync against later edits, same pattern AlertsPage
  // itself already uses for its own risk_tier/status deep-link params.
  const [searchParams] = useSearchParams();
  const jumpToDetectionId = searchParams.get('detection');
  const rowRefs = useRef(new Map<string, HTMLTableRowElement>());
  const hasScrolledToJumpTarget = useRef(false);

  const detections = useFeedWithFallbackPoll<ListDetectionsResponse>(
    queryKeys.detections({ limit: FEED_LIMIT }),
    `/api/detections?limit=${FEED_LIMIT}`
  );
  const actions = useFeedWithFallbackPoll<ListActionsResponse>(
    queryKeys.actions({ limit: FEED_LIMIT }),
    `/api/actions?limit=${FEED_LIMIT}`
  );
  const predictions = useFeedWithFallbackPoll<ListPathPredictResponse>(
    queryKeys.pathpredict({ limit: FEED_LIMIT }),
    `/api/pathpredict?limit=${FEED_LIMIT}`
  );

  const isLoading = detections.isLoading || actions.isLoading || predictions.isLoading;
  const isError = detections.isError || actions.isError || predictions.isError;

  const rows = useMemo(
    () =>
      detections.data && actions.data && predictions.data
        ? buildEventStreamRows(detections.data.detections, actions.data.actions, predictions.data.predictions)
        : [],
    [detections.data, actions.data, predictions.data]
  );

  // Jump-to-event: scroll the matching row into view once, the first
  // time it's actually on the page (data may still be loading on the
  // first render that has it, so this re-checks on every row change
  // rather than firing only on mount). Never re-fires on a later poll
  // refresh - a once-per-navigation jump, not a sticky pin.
  useEffect(() => {
    if (!jumpToDetectionId || hasScrolledToJumpTarget.current) return;
    const target = rows.find((r) => r.detectionId === jumpToDetectionId);
    if (!target) return;
    const el = rowRefs.current.get(target.id);
    if (!el) return;
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    hasScrolledToJumpTarget.current = true;
  }, [rows, jumpToDetectionId]);

  return (
    <section className="screen">
      <PageHeader
        title="Live Event Stream"
        sub="Rolling feed across every pipeline stage - DECEPT, ML, INTEL, FUSE, PRED, RESP, COLLECT"
      />
      {isLoading || isError ? (
        <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />
      ) : rows.length === 0 ? (
        <StateMessage empty="No pipeline events yet." />
      ) : (
        <div className="card">
          <div className="tw">
            <table>
              <thead>
                <tr>
                  <th>Stage</th>
                  <th>Host</th>
                  <th>Event</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr
                    key={row.id}
                    ref={(el) => {
                      if (el) rowRefs.current.set(row.id, el);
                      else rowRefs.current.delete(row.id);
                    }}
                    className={row.detectionId === jumpToDetectionId ? 'row-jump' : undefined}
                  >
                    <td>
                      <Tag tone={STAGE_TONE[row.stage]}>{row.stage}</Tag>
                    </td>
                    <td>{row.host}</td>
                    <td>{row.description}</td>
                    <td className="sub">{new Date(row.timestamp).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
