// Stub - task B1.4 + F1.7. The real M1-M6 module-health concept this
// screen's design assumes doesn't exist in this codebase
// (dashboard-vs-backend-gap.md's "Integrations" section) - nothing to
// wire up until that endpoint exists.
export function IntegrationsPage() {
  return (
    <div>
      <h1 className="mb-4 text-lg font-semibold text-gray-900">Integrations</h1>
      <p className="text-sm text-gray-500">
        No backend health-check endpoint exists yet (task B1.4) - see planning/dashboard-vs-backend-gap.md's
        "Integrations" section.
      </p>
    </div>
  );
}
