// Loading / error / empty states in the card language - ported from the
// team's M6 design (components/StateMessage.jsx). `empty` is used for
// this project's own "never fabricate data" disclosures (e.g. "no backend
// data source exists for this yet"), not just a generic zero-results case.
import type { ReactNode } from 'react';

export function StateMessage({
  loading,
  error,
  empty,
  onRetry,
}: {
  loading?: boolean;
  error?: { message: string } | null;
  empty?: ReactNode;
  onRetry?: () => void;
}) {
  return (
    <div className="card">
      <div className="pad mut">
        {loading ? 'Loading…' : error ? (
          <>
            {error.message}
            {onRetry && (
              <>
                {' '}
                <button type="button" className="link" onClick={onRetry}>
                  Retry
                </button>
              </>
            )}
          </>
        ) : (
          empty
        )}
      </div>
    </div>
  );
}
