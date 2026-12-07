// Task B1.5 + F1.8. Real SHAP attribution over the real RF+XGBoost
// ensemble (backend/shap_explain.py's combined TreeExplainer attribution,
// GET /api/alerts/<id>/explanation) - closes what was "the single largest
// real gap in the project" (planning/dashboard-vs-backend-gap.md). Reused
// the team's M6 `.bar` CSS language (styles/app.css) for the diverging
// contribution chart, but the data underneath is real, not the design's
// invented 7 feature names.
import { useNavigate, useParams } from 'react-router-dom';

import { PageHeader } from '../components/PageHeader';
import { ShapExplanationPanel } from '../components/ShapExplanationPanel';
import { StateMessage } from '../components/StateMessage';
import { ApiRequestError } from '../lib/apiClient';
import { useAlertExplanation } from '../lib/queries';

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

  return (
    <section className="screen">
      <PageHeader title="SHAP Explanation" sub="Per-feature model attribution for this alert" back={backProps} />
      <div className="grid">
        <ShapExplanationPanel data={data} />
      </div>
    </section>
  );
}
