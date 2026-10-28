// Task B1.3 + F1.6. Real presence check of the 7 known decoy files on
// airdr-target via GET /api/honeyfiles - there is no honeyfile registry
// JSON (see backend/honeyfiles.py's own module docstring for the full
// story: the aicm.py comment describing one was aspirational, not real).
// Trigger history comes from the real action store instead
// (GET /api/actions?signal=honeyfile), not a separate registry read.
import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { Tag } from '../components/Badges';
import { useActions, useHoneyFiles } from '../lib/queries';

function PresenceBadge({ present }: { present: boolean | null }) {
  if (present === null) {
    return <Tag tone="gr">Unknown</Tag>;
  }
  return present ? <Tag tone="ok" icon="check">Present</Tag> : <Tag tone="crit" icon="alert">Missing</Tag>;
}

export function HoneyFilesPage() {
  const { data, isLoading, isError } = useHoneyFiles();
  const triggers = useActions({ signal: 'honeyfile', limit: 10 });

  return (
    <section className="screen">
      <PageHeader title="Honey Files" sub="Deception path · interaction is treated as a high-confidence alert" />
      <div className="grid">
        <div className="c7">
          {isLoading || isError || !data ? (
            <StateMessage loading={isLoading} error={isError ? { message: 'Could not reach the backend.' } : null} />
          ) : (
            <div className="card">
              <h3 className="rule">Decoy files</h3>
              <div className="tw">
                <table>
                  <thead>
                    <tr>
                      <th>Path</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.honeyfiles.map((hf) => (
                      <tr key={hf.path}>
                        <td className="mono">{hf.path}</td>
                        <td>
                          <PresenceBadge present={hf.present} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
        <div className="c5">
          <div className="card">
            <h3 className="rule">Recent triggers</h3>
            {triggers.isLoading ? (
              <div className="pad mut">Loading…</div>
            ) : (triggers.data?.actions.length ?? 0) === 0 ? (
              <div className="pad mut">No honey-file access has been logged yet.</div>
            ) : (
              <ul className="tl">
                {triggers.data?.actions.map((action) => (
                  <li key={action.action_id} className="hot">
                    <time>{new Date(action.created_at).toLocaleTimeString()}</time>
                    <span className="mono">{(action.trigger.file_path as string | undefined) ?? action.trigger.entity ?? '—'}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
