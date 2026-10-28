// Task B1.5 + F1.8. Real SHAP attribution over the real RF+XGBoost
// ensemble (backend/shap_explain.py's combined TreeExplainer attribution,
// GET /api/alerts/<id>/explanation) - closes what was "the single largest
// real gap in the project" (planning/dashboard-vs-backend-gap.md). Reused
// the team's M6 `.bar` CSS language (styles/app.css) for the diverging
// contribution chart, but the data underneath is real, not the design's
// invented 7 feature names.
import { useNavigate, useParams } from 'react-router-dom';

import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { ApiRequestError } from '../lib/apiClient';
import { useAlertExplanation } from '../lib/queries';
import type { ShapContribution } from '../lib/types';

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
      <span className="mono">{contribution.shap_value >= 0 ? '+' : ''}{contribution.shap_value.toFixed(3)}</span>
    </div>
  );
}

export function ShapPage() {
  const { actionId } = useParams<{ actionId: string }>();
  const navigate = useNavigate();
  const { data, isLoading, isError, error } = useAlertExplanation(actionId);

  const backProps = { label: `Alert ${actionId?.slice(0, 10) ?? ''}`, onClick: () => navigate(-1) };

  if (isLoading || isError || !data) {
    const message =
      error instanceof ApiRequestError && error.status === 404 ? 'Alert not found.' : 'Could not reach the backend.';
    return (
      <section className="screen">
        <PageHeader title="SHAP Explanation" sub="Per-feature model attribution for this alert" back={backProps} />
        <StateMessage loading={isLoading} error={isError ? { message } : null} />
      </section>
    );
  }

  if (!data.available || !data.contributions) {
    return (
      <section className="screen">
        <PageHeader title="SHAP Explanation" sub="Per-feature model attribution for this alert" back={backProps} />
        <StateMessage
          empty={
            'No feature attribution available for this alert - it has no ML-sourced trigger (e.g. a pure ' +
            'honey-file access bypasses ML scoring entirely), so there is nothing to attribute.'
          }
        />
      </section>
    );
  }

  const scale = Math.max(...data.contributions.map((c) => Math.abs(c.shap_value)), 1e-9);

  return (
    <section className="screen">
      <PageHeader title="SHAP Explanation" sub="Per-feature model attribution for this alert" back={backProps} />
      <div className="grid">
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
              {data.contributions.map((c) => (
                <ContributionBar key={c.feature} contribution={c} scale={scale} />
              ))}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
