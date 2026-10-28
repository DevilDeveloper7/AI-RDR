// New stub, reached from ResponsePage's Evidence section - task's own
// honest-gap convention applied to a screen this project didn't have a
// stub for yet. The team's M6 design (DevilDeveloper7/AI-RDR,
// m6/frontend/src/pages/ShapPage.jsx) shows a real-looking SHAP
// attribution bar chart + "Ransomware likelihood: 94%" card, but per
// planning/dashboard-vs-backend-gap.md's "SHAP Explanation" section this
// is the single largest real gap in the project: no SHAP (or any
// attribution) computation exists anywhere in this codebase, and the
// design's 7 named features don't match the real model's actual 8
// FEATURE_COLUMNS at all. Rendering the team's bars against our data
// would mean fabricating attribution values this backend has never
// computed - exactly what this project's own discipline forbids, so this
// stays an honest placeholder instead.
import { useNavigate, useParams } from 'react-router-dom';

import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';

export function ShapPage() {
  const { actionId } = useParams<{ actionId: string }>();
  const navigate = useNavigate();

  return (
    <section className="screen">
      <PageHeader
        title="SHAP Explanation"
        sub="Per-feature model attribution for this alert"
        back={{ label: `Alert ${actionId?.slice(0, 10) ?? ''}`, onClick: () => navigate(-1) }}
      />
      <StateMessage
        empty={
          'No SHAP (or any attribution) computation exists in this project yet - see ' +
          'planning/dashboard-vs-backend-gap.md\'s "SHAP Explanation" section. The real RF+XGBoost ensemble ' +
          '(pipeline/training/model.py) never imports or calls the shap library, so there is no real per-feature ' +
          'attribution to show for this or any alert.'
        }
      />
    </section>
  );
}
