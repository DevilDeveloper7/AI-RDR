// Stub - task B1.2 + F1.5, reskinned onto the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/pages/ThreatIntelPage.jsx)
// but still an honest stub, not a real port: the real
// OpenSearchThreatIntelCache (backend/risk_fusion.py) is never
// constructed anywhere in backend/app.py today - confirmed by reading
// the code, not assumed - so there is no live route to call yet. Its
// real document schema IS fully known (ioc_type/ioc_value/matched/
// indicator/source/cache_expiry), so wiring a real GET /api/threat-intel
// route is a scoped, low-risk follow-up (same credential-provisioning
// pattern as backend/storage_health.py's), just not done blind in this
// pass. When it exists, this page should show the real binary `matched`
// flag only - this project's ThreatIntelResult has no 4-level
// Malicious/Suspicious/Unknown/Clean reputation scale to show.
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';

export function ThreatIntelligencePage() {
  return (
    <section className="screen">
      <PageHeader
        title="Threat Intelligence"
        sub="Enrichment context attached to alerts. Not used for the detection decision."
      />
      <StateMessage
        empty={
          'No backend route exposes cached threat-intel lookups yet (task B1.2) - see ' +
          'planning/dashboard-vs-backend-gap.md\'s "Threat Intelligence" section. The real cache ' +
          '(OpenSearchThreatIntelCache) exists with a known schema but nothing in backend/app.py constructs it yet.'
        }
      />
    </section>
  );
}
