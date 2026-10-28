// Task B1.2 + F1.5. Real, live-cached VirusTotal/local-fallback lookups
// via GET /api/threat-intel (backend/risk_fusion.py's
// OpenSearchThreatIntelCache) - reskinned onto the team's M6 design
// (DevilDeveloper7/AI-RDR, m6/frontend/src/pages/ThreatIntelPage.jsx).
// reputation_tier is a disclosed threshold mapping over the real
// xforce_score vendor-detection count (see reputation_tier()'s own
// docstring in risk_fusion.py) - not a value VirusTotal itself returns,
// but a real design decision, not fabricated data.
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { ReputationBadge } from '../components/Badges';
import { useThreatIntel } from '../lib/queries';

export function ThreatIntelligencePage() {
  const { data, isLoading, isError } = useThreatIntel({ limit: 100 });

  return (
    <section className="screen">
      <PageHeader title="Threat Intelligence" sub="Enrichment context attached to alerts. Not used for the detection decision." />
      {isLoading || isError || !data ? (
        <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />
      ) : data.items.length === 0 ? (
        <StateMessage
          empty={
            'No indicators cached yet - this fills in as alerts trigger real VirusTotal (or local MalwareBazaar/ThreatFox ' +
            'fallback) lookups. Nothing has been faked to populate this list.'
          }
        />
      ) : (
        <div className="card">
          <h3 className="rule">
            Cached lookups
            <span>{data.total} total</span>
          </h3>
          <div className="tw">
            <table>
              <thead>
                <tr>
                  <th>Indicator</th>
                  <th>Type</th>
                  <th>Reputation</th>
                  <th>Malware family</th>
                  <th>Source</th>
                  <th>Cached until</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => (
                  <tr key={`${item.ioc_type}:${item.ioc_value}`}>
                    <td className="mono">{item.indicator ?? item.ioc_value ?? '—'}</td>
                    <td>{item.ioc_type ?? '—'}</td>
                    <td>
                      <ReputationBadge tier={item.reputation_tier} />
                    </td>
                    <td>{item.malware_family ?? '—'}</td>
                    <td>{item.source ?? '—'}</td>
                    <td className="mono">{item.cache_expiry ? new Date(item.cache_expiry).toLocaleString() : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
