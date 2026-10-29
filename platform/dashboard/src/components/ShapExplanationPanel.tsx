// Shared "grid children" rendering for a resolved SHAP explanation
// (stat tiles + the diverging per-feature contribution chart) - extracted
// out of ShapPage.tsx (task F1.8's original standalone screen) so
// ResponsePage.tsx can embed the exact same rendering inline instead of
// duplicating it. The caller still owns fetching (useAlertExplanation)
// and the available/contributions guard - this only renders once both
// are known to be present.
import type { AlertExplanation, ShapContribution } from '../lib/types';

function ContributionBar({ contribution, scale }: { contribution: ShapContribution; scale: number }) {
  const pct = scale > 0 ? (Math.abs(contribution.shap_value) / scale) * 50 : 0;
  const color = contribution.direction === 'toward_ransomware' ? 'var(--danger)' : 'var(--success)';
  const left = contribution.shap_value >= 0 ? '50%' : `${50 - pct}%`;

  return (
    <div className="bar">
      <b>{contribution.label}</b>
      <div className="t">
        <div className="axis" />
        <i style={{ left, width: `${pct}%`, background: color }} />
      </div>
      <span className="mono">
        {contribution.shap_value >= 0 ? '+' : ''}
        {contribution.shap_value.toFixed(3)}
      </span>
    </div>
  );
}

// Renders as a set of `.grid` children (c4/c4/c4/c12) - the caller wraps
// this in its own `<div className="grid">`, same as ShapPage's own usage.
// `data.contributions` must already be known non-empty/defined by the
// caller (ShapPage/ResponsePage both guard `data.available && data.contributions`
// before rendering this).
export function ShapExplanationPanel({ data }: { data: AlertExplanation }) {
  const contributions = data.contributions ?? [];
  const scale = Math.max(...contributions.map((c) => Math.abs(c.shap_value)), 1e-9);

  return (
    <>
      <div className="c4">
        <div className="card stat crit">
          <small>Ransomware likelihood</small>
          <b>{((data.ransomware_probability ?? 0) * 100).toFixed(0)}%</b>
        </div>
      </div>
      <div className="c4">
        <div className="card stat">
          <small>Detection threshold</small>
          <b>{((data.threshold ?? 0) * 100).toFixed(0)}%</b>
        </div>
      </div>
      <div className="c4">
        <div className="card stat">
          <small>Model</small>
          <b style={{ fontSize: 18 }}>{data.model}</b>
        </div>
      </div>
      <div className="c12">
        <div className="card">
          <h3 className="rule">Feature contributions</h3>
          <div className="pad">
            <p className="mut" style={{ marginTop: 0 }}>
              {data.explanation_line}
            </p>
            {contributions.map((c) => (
              <ContributionBar key={c.feature} contribution={c} scale={scale} />
            ))}
          </div>
        </div>
      </div>
    </>
  );
}
