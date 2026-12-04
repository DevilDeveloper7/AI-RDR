// Task B1.4 + F1.7. Real, live-checked component status via
// GET /api/system/health - not the team design's named M1-M6
// module/contract-test concept (dashboard-vs-backend-gap.md: "this
// entire screen's data model has no backend concept at all"), which this
// backend genuinely has no equivalent of. Lists this project's actual
// real components instead (IRDP/ARM/AICM's own OpenSearch cluster, the
// M2 inference service, this API process itself, and the two optional
// integrations - VirusTotal, PathPredict - that degrade cleanly when
// unconfigured rather than being wired at all).
//
// 2026-12-04: rebuilt around the live Falco -> Kafka -> Faust -> ARM
// pipeline (data.components, backend/pipeline_health.py) plus the stores
// and services this backend checks itself. VirusTotal is gone from the
// live list; it and Wazuh/IRDP are shown under "Retired" with dates.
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

function toneForComponentStatus(status: string): Tone {
  if (status === 'active' || status === 'reachable' || status === 'enabled') return 'ok';
  if (status === 'stale' || status === 'disabled') return 'med';
  if (status === 'unreachable') return 'crit';
  return 'gr';
}

export function IntegrationsPage() {
  const { data, isLoading, isError } = useSystemHealth();

  return (
    <section className="screen">
      <PageHeader title="Integrations" sub="Real component status, not a fabricated checklist" />
      {isLoading || isError || !data ? (
        <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
          <div className="card">
            <h3 className="rule">Detection and response pipeline</h3>
            <div className="tw">
              <table>
                <thead>
                  <tr>
                    <th>Component</th>
                    <th>Runs on</th>
                    <th>Status</th>
                    <th>Detail</th>
                  </tr>
                </thead>
                <tbody>
                  {(data.components ?? []).map((c) => (
                    <tr key={c.id}>
                      <td>{c.name}</td>
                      <td>{c.runs_on}</td>
                      <td>
                        <Tag tone={c.mode?.toUpperCase() === 'MOCK' ? 'med' : toneForComponentStatus(c.status)}>
                          {c.mode ? `${c.status} · ${c.mode}` : c.status}
                        </Tag>
                      </td>
                      <td className="mut" style={{ fontSize: 13 }}>
                        {c.detail}
                      </td>
                    </tr>
                  ))}
                  <tr>
                    <td>AI-RDR API: ARM, risk fusion, fast-freeze cases</td>
                    <td>airdr-detect</td>
                    <td>
                      <Tag tone={toneForServiceStatus(data.airdr_flask_service)}>{data.airdr_flask_service}</Tag>
                    </td>
                    <td className="mut" style={{ fontSize: 13 }}>
                      This process. If this page loaded, it is answering.
                    </td>
                  </tr>
                  <tr>
                    <td>OpenSearch store</td>
                    <td>airdr-siem (Wazuh indexer)</td>
                    <td>
                      <Tag tone={toneForClusterStatus(data.opensearch)}>{data.opensearch}</Tag>
                    </td>
                    <td className="mut" style={{ fontSize: 13 }}>
                      Holds ARM actions and cases, ML detections and the response audit. Only the indexer runs; the
                      Wazuh manager and dashboard are stopped.
                    </td>
                  </tr>
                  <tr>
                    <td>M2 inference service (second opinion)</td>
                    <td>airdr-detect</td>
                    <td>
                      <Tag tone={toneForServiceStatus(data.airdr_m2_service)}>{data.airdr_m2_service}</Tag>
                    </td>
                    <td className="mut" style={{ fontSize: 13 }}>
                      Pavel's m2_pipeline classifier. Display-only; it never drives a response.
                    </td>
                  </tr>
                  <tr>
                    <td>PathPredict</td>
                    <td>airdr-detect</td>
                    <td>
                      <Tag tone={toneForBool(data.pathpredict_wired)}>{data.pathpredict_wired ? 'Wired' : 'Not wired'}</Tag>
                    </td>
                    <td className="mut" style={{ fontSize: 13 }}>
                      Display-only directory-order forecast.
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            {!data.components && (
              <div className="pad mut">This backend does not report pipeline components yet (older version).</div>
            )}
          </div>

          {(data.retired?.length ?? 0) > 0 && (
            <div className="card">
              <h3 className="rule">Retired</h3>
              <div className="tw">
                <table>
                  <thead>
                    <tr>
                      <th>Component</th>
                      <th>Retired</th>
                      <th>Why / what replaced it</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.retired!.map((r) => (
                      <tr key={r.name}>
                        <td>{r.name}</td>
                        <td className="mono">{r.retired}</td>
                        <td className="mut" style={{ fontSize: 13 }}>
                          {r.note}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
