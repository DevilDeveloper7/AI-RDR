// Stub - task B1.2 + F1.5. The backend's ThreatIntelCache has no HTTP
// exposure yet (dashboard-vs-backend-gap.md's "Threat Intelligence"
// section), so there's nothing real to fetch here yet.
export function ThreatIntelligencePage() {
  return (
    <div>
      <h1 className="mb-4 text-lg font-semibold text-gray-900">Threat Intelligence</h1>
      <p className="text-sm text-gray-500">
        No backend route exposes cached threat-intel lookups yet (task B1.2) - see
        planning/dashboard-vs-backend-gap.md's "Threat Intelligence" section.
      </p>
    </div>
  );
}
