// Stub - task B1.3 + F1.6. dashboard-vs-backend-gap.md: "no backend
// support, at any layer" - the real honeyfile registry is a flat JSON
// file on one host, never read by backend/app.py. Nothing to wire up
// yet; this page honestly says so rather than fabricating data.
export function HoneyFilesPage() {
  return (
    <div>
      <h1 className="mb-4 text-lg font-semibold text-gray-900">Honey Files</h1>
      <p className="text-sm text-gray-500">
        No backend data source exists for this yet (task B1.3) - see planning/dashboard-vs-backend-gap.md's "Honey
        Files" section.
      </p>
    </div>
  );
}
