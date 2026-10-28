// Task B1.4 + F1.7. Real, live-checked component status via
// GET /api/system/health - not the team design's named M1-M6
// module/contract-test concept (dashboard-vs-backend-gap.md: "this
// entire screen's data model has no backend concept at all"), which this
// backend genuinely has no equivalent of. Lists this project's actual
// real components instead (IRDP/ARM/AICM's own OpenSearch cluster, the
// M2 inference service, this API process itself, and the two optional
// integrations - VirusTotal, PathPredict - that degrade cleanly when
// unconfigured rather than being wired at all).
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { Tag } from '../components/Badges';
import { useSystemHealth } from '../lib/queries';

type Tone = 'crit' | 'high' | 'med' | 'ok' | 'info' | 'gr';

function toneForClusterStatus(status: string): Tone {
  if (status === 'green') return 'ok';
  if (status === 'yellow') return 'med';
  if (status === 'red' || status === 'unreachable') return 'crit';
  return 'gr';
}

function toneForServiceStatus(status: string): Tone {
  if (status === 'active') return 'ok';
  if (status === 'unknown') return 'gr';
  return 'crit'; // inactive/failed/activating/deactivating - systemctl's own real states
}

function toneForBool(value: boolean): Tone {
  return value ? 'ok' : 'gr';
}

export function IntegrationsPage() {
  const { data, isLoading, isError } = useSystemHealth();

  return (
    <section className="screen">
      <PageHeader title="Integrations" sub="Real component status, not a fabricated checklist" />
      {isLoading || isError || !data ? (
        <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />
      ) : (
        <div className="card">
          <h3 className="rule">Components</h3>
          <div className="tw">
            <table>
              <thead>
                <tr>
                  <th>Component</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    OpenSearch cluster
                    <span className="sub">Backs IRDP, ARM, AICM, and this screen's own checks</span>
                  </td>
                  <td>
                    <Tag tone={toneForClusterStatus(data.opensearch)}>{data.opensearch}</Tag>
                  </td>
                </tr>
                <tr>
                  <td>
                    AI-RDR M2 inference service
                    <span className="sub">Pavel's m2_pipeline behavioral classifier - display-only second opinion</span>
                  </td>
                  <td>
                    <Tag tone={toneForServiceStatus(data.airdr_m2_service)}>{data.airdr_m2_service}</Tag>
                  </td>
                </tr>
                <tr>
                  <td>
                    AI-RDR API (this process)
                    <span className="sub">If this loaded, it's answering</span>
                  </td>
                  <td>
                    <Tag tone={toneForServiceStatus(data.airdr_flask_service)}>{data.airdr_flask_service}</Tag>
                  </td>
                </tr>
                <tr>
                  <td>
                    VirusTotal threat-intel lookups
                    <span className="sub">Optional - degrades cleanly to no enrichment when unconfigured</span>
                  </td>
                  <td>
                    <Tag tone={toneForBool(data.virustotal_api_key_configured)}>
                      {data.virustotal_api_key_configured ? 'Configured' : 'Not configured'}
                    </Tag>
                  </td>
                </tr>
                <tr>
                  <td>
                    PathPredict
                    <span className="sub">Display-only directory-order forecast (no live signal on this target, see spec)</span>
                  </td>
                  <td>
                    <Tag tone={toneForBool(data.pathpredict_wired)}>{data.pathpredict_wired ? 'Wired' : 'Not wired'}</Tag>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
