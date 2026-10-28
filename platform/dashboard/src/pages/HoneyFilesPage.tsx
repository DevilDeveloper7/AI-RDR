// Stub - task B1.3 + F1.6, reskinned onto the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/pages/HoneyFilesPage.jsx +
// components/HoneyTable.jsx) but still an honest stub, not a real port:
// dashboard-vs-backend-gap.md's "no backend support, at any layer" still
// holds. The real honeyfile registry (`/tmp/honeyfile_registry.json`) is
// a flat JSON file on one host (airdr-target, 7 files across 2
// directories), never read by backend/app.py, and its exact on-disk
// shape has never been directly verified in this codebase - reading it
// live would mean guessing a schema, which this project's "never
// fabricate data" discipline rules out. Wiring this for real needs: (1)
// a verified read of that file's actual shape, (2) a new backend route
// to expose it (the project already has a real SSH path to airdr-target
// via backend/host_controller.py's SSHHostController, so this is
// feasible as a dedicated follow-up, just not blind-coded here).
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';

export function HoneyFilesPage() {
  return (
    <section className="screen">
      <PageHeader title="Honey Files" sub="Deception path · interaction is treated as a high-confidence alert" />
      <StateMessage
        empty={
          'No backend data source exists for this yet (task B1.3) - see planning/dashboard-vs-backend-gap.md\'s ' +
          '"Honey Files" section. The real registry lives on airdr-target as a flat JSON file that backend/app.py ' +
          'has never read; wiring a real route for it is a scoped follow-up, not done here to avoid guessing its schema.'
        }
      />
    </section>
  );
}
