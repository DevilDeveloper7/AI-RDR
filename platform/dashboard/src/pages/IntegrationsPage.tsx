// Stub - task B1.4 + F1.7, reskinned onto the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/pages/IntegrationsPage.jsx)
// but still an honest stub, not a real port: the team's design assumes a
// named M1-M6 module-health/contract-test concept
// (dashboard-vs-backend-gap.md's "zero overlap... this entire screen's
// data model has no backend concept at all"). This codebase's real
// module names are IRDP/ARM/AICM/Risk Fusion/PathPredict, not M1-M6, and
// GET /health only reports one flat "ok", not a per-component breakdown.
// A real, honest version of this screen would need a genuinely new
// health-check concept built against this project's actual components -
// not invented here to avoid fabricating connectivity statuses this
// backend can't back up.
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';

export function IntegrationsPage() {
  return (
    <section className="screen">
      <PageHeader title="Integrations" sub="Interface contracts between modules" />
      <StateMessage
        empty={
          'No backend health-check endpoint exists yet (task B1.4) - see planning/dashboard-vs-backend-gap.md\'s ' +
          '"Integrations" section. GET /health reports one flat status, not a per-component breakdown, and this ' +
          "backend's real module names (IRDP/ARM/AICM/Risk Fusion/PathPredict) don't match the M1-M6 concept this " +
          'screen was designed around.'
        }
      />
    </section>
  );
}
