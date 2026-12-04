import type { ContainmentState, RelatedContainment } from './types';

// The most decisive thing that happened to an alert's process across its
// linked containment records: terminated > frozen > failed > released.
export function strongestContainment(related: RelatedContainment[] | undefined): RelatedContainment | undefined {
  const rank: Record<ContainmentState, number> = { terminated: 3, frozen: 2, failed: 1, released: 0 };
  return [...(related ?? [])].sort((a, b) => rank[b.state] - rank[a.state])[0];
}
