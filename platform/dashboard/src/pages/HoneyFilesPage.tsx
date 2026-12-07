// Task B1.3 + F1.6. Real presence check of the 7 known decoy files on
// airdr-target via GET /api/honeyfiles - there is no honeyfile registry
// JSON (see backend/honeyfiles.py's own module docstring for the full
// story: the aicm.py comment describing one was aspirational, not real).
// Trigger history comes from the real action store instead
// (GET /api/actions?signal=honeyfile), not a separate registry read.
//
// "Deployed" column + create/update/delete (task "remote honeyfile
// creation", 2026-10-29, extended same day with update/delete):
// deployed_at is a real fact for every row - the IaC-commit date for the
// 7 static decoys, or the real creation timestamp for one added through
// the form below. Every write control here is administrator-only,
// server-side too - hidden for an analyst session rather than
// shown-then-403'd. Editing never pre-fills the real current content:
// reading it back would itself be a live read of the honeypot, exactly
// the kind of probe backend/honeyfiles.py's module docstring explains
// this project got burned by once already - an edit always replaces the
// file's content wholesale, starting from a blank field.
import { Fragment, useState, type FormEvent } from 'react';

import { PageHeader } from '../components/PageHeader';
import { StateMessage } from '../components/StateMessage';
import { Tag } from '../components/Badges';
import { useAuth } from '../hooks/useAuth';
import { ApiRequestError } from '../lib/apiClient';
import type { HoneyFileEntry } from '../lib/types';
import { useActions, useCreateHoneyFile, useDeleteHoneyFile, useHoneyFiles, useUpdateHoneyFile } from '../lib/queries';

function PresenceBadge({ present }: { present: boolean | null }) {
  if (present === null) {
    return <Tag tone="gr">Unknown</Tag>;
  }
  return present ? <Tag tone="ok" icon="check">Present</Tag> : <Tag tone="crit" icon="alert">Missing</Tag>;
}

// Shared by the standalone "Add a decoy file" card (isUpdate=false, path
// editable) and the inline per-row editor (isUpdate=true, path fixed to
// that row) - both are the exact same remote write, just POST vs PUT.
function HoneyFileForm({
  initialPath = '',
  isUpdate = false,
  onDone,
}: {
  initialPath?: string;
  isUpdate?: boolean;
  onDone?: () => void;
}) {
  const [path, setPath] = useState(initialPath);
  const [content, setContent] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [justSaved, setJustSaved] = useState<string | null>(null);
  const createHoneyFile = useCreateHoneyFile();
  const updateHoneyFile = useUpdateHoneyFile();
  const mutation = isUpdate ? updateHoneyFile : createHoneyFile;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setJustSaved(null);
    try {
      const saved = await mutation.mutateAsync({ path: path.trim(), content: content.trim() || undefined });
      setJustSaved(saved.path);
      if (!isUpdate) {
        setPath('');
      }
      setContent('');
      onDone?.();
    } catch (err) {
      // Backend's own validation/SSH-failure message, shown verbatim -
      // same convention as LoginPage's error display.
      setError(
        err instanceof ApiRequestError ? err.message : `Could not ${isUpdate ? 'update' : 'create'} the decoy file.`
      );
    }
  };

  const fieldId = isUpdate ? `honeyfile-content-${initialPath}` : 'honeyfile-content';

  return (
    <form onSubmit={handleSubmit} className={isUpdate ? undefined : 'pad'}>
      {!isUpdate && (
        <>
          <label htmlFor="honeyfile-path" style={{ display: 'block', fontSize: 'var(--fs-sm)', marginBottom: 6 }}>
            Path (under /srv/finance or /srv/records)
          </label>
          <input
            id="honeyfile-path"
            className="ta"
            style={{ minHeight: 'unset', height: 42, marginBottom: 12, resize: 'none' }}
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="/srv/finance/Annual_Audit_2027.xlsx"
            required
          />
        </>
      )}

      <label htmlFor={fieldId} style={{ display: 'block', fontSize: 'var(--fs-sm)', marginBottom: 6 }}>
        {isUpdate
          ? 'New content (replaces the file entirely - leave blank to reset it to the default decoy text)'
          : 'Content (optional - a realistic default is used if left blank)'}
      </label>
      <textarea
        id={fieldId}
        className="ta"
        style={{ marginBottom: 12 }}
        value={content}
        onChange={(e) => setContent(e.target.value)}
      />

      {error && <p style={{ color: 'var(--primary-red)', fontSize: 'var(--fs-sm)', marginBottom: 12 }}>{error}</p>}
      {justSaved && !isUpdate && (
        <p style={{ color: 'var(--success)', fontSize: 'var(--fs-sm)', marginBottom: 12 }}>
          Created {justSaved} on airdr-target.
        </p>
      )}

      <div style={{ display: 'flex', gap: 8 }}>
        <button type="submit" className="btn p" disabled={mutation.isPending}>
          {mutation.isPending ? (isUpdate ? 'Saving…' : 'Creating…') : isUpdate ? 'Save' : 'Create decoy file'}
        </button>
        {isUpdate && (
          <button type="button" className="btn" onClick={onDone}>
            Cancel
          </button>
        )}
      </div>
    </form>
  );
}

function DeleteHoneyFileButton({ path, armed, onArm, onDisarm }: { path: string; armed: boolean; onArm: () => void; onDisarm: () => void }) {
  const deleteHoneyFile = useDeleteHoneyFile();
  const [error, setError] = useState<string | null>(null);

  const handleConfirm = async () => {
    setError(null);
    try {
      await deleteHoneyFile.mutateAsync({ path });
      onDisarm();
    } catch (err) {
      setError(err instanceof ApiRequestError ? err.message : 'Could not delete the decoy file.');
    }
  };

  if (!armed) {
    return (
      <button type="button" className="btn" onClick={onArm}>
        Delete
      </button>
    );
  }

  return (
    <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
      <button
        type="button"
        className="btn"
        style={{ borderColor: 'var(--primary-red)', color: 'var(--primary-red)' }}
        onClick={handleConfirm}
        disabled={deleteHoneyFile.isPending}
      >
        {deleteHoneyFile.isPending ? 'Deleting…' : 'Confirm delete'}
      </button>
      <button type="button" className="btn" onClick={onDisarm}>
        Cancel
      </button>
      {error && <span style={{ color: 'var(--primary-red)', fontSize: 'var(--fs-sm)' }}>{error}</span>}
    </span>
  );
}

function HoneyFileRowActions({
  hf,
  editingPath,
  setEditingPath,
  confirmDeletePath,
  setConfirmDeletePath,
}: {
  hf: HoneyFileEntry;
  editingPath: string | null;
  setEditingPath: (path: string | null) => void;
  confirmDeletePath: string | null;
  setConfirmDeletePath: (path: string | null) => void;
}) {
  if (editingPath === hf.path) {
    return (
      <button type="button" className="btn" onClick={() => setEditingPath(null)}>
        Cancel
      </button>
    );
  }
  return (
    <span style={{ display: 'inline-flex', gap: 6, flexWrap: 'wrap' }}>
      <button
        type="button"
        className="btn"
        onClick={() => {
          setEditingPath(hf.path);
          setConfirmDeletePath(null);
        }}
      >
        Edit
      </button>
      {hf.source === 'custom' ? (
        <DeleteHoneyFileButton
          path={hf.path}
          armed={confirmDeletePath === hf.path}
          onArm={() => {
            setConfirmDeletePath(hf.path);
            setEditingPath(null);
          }}
          onDisarm={() => setConfirmDeletePath(null)}
        />
      ) : (
        <button
          type="button"
          className="btn"
          disabled
          title="Ansible-declared - remove it via ansible-devops-staff's setup_airdr_target.yml instead, not through this API"
        >
          Delete
        </button>
      )}
    </span>
  );
}

export function HoneyFilesPage() {
  const { data, isLoading, isError } = useHoneyFiles();
  const triggers = useActions({ signal: 'honeyfile', limit: 10 });
  const { role } = useAuth();
  const isAdmin = role === 'administrator';
  const [editingPath, setEditingPath] = useState<string | null>(null);
  const [confirmDeletePath, setConfirmDeletePath] = useState<string | null>(null);
  const columnCount = isAdmin ? 4 : 3;

  return (
    <section className="screen">
      <PageHeader title="Honey Files" sub="Deception path · interaction is treated as a high-confidence alert" />
      <div className="grid">
        <div className="c7" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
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
                      <th>Deployed</th>
                      {isAdmin && <th>Actions</th>}
                    </tr>
                  </thead>
                  <tbody>
                    {data.honeyfiles.map((hf) => (
                      <Fragment key={hf.path}>
                        <tr>
                          <td className="mono">{hf.path}</td>
                          <td>
                            <PresenceBadge present={hf.present} />
                          </td>
                          <td className="mut">{new Date(hf.deployed_at).toLocaleDateString()}</td>
                          {isAdmin && (
                            <td>
                              <HoneyFileRowActions
                                hf={hf}
                                editingPath={editingPath}
                                setEditingPath={setEditingPath}
                                confirmDeletePath={confirmDeletePath}
                                setConfirmDeletePath={setConfirmDeletePath}
                              />
                            </td>
                          )}
                        </tr>
                        {editingPath === hf.path && (
                          <tr>
                            <td colSpan={columnCount} className="pad">
                              <HoneyFileForm initialPath={hf.path} isUpdate onDone={() => setEditingPath(null)} />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
          {isAdmin && (
            <>
              <div className="note">
                Creating, editing, or deleting a decoy here performs a real write/delete on airdr-target inside an
                auditd-watched directory - no extra registration or backend restart is needed for it to be detected
                (the existing directory-level auditd watch and Wazuh rule cover it automatically), but it IS expected
                to raise a genuine "Honey-File Trigger" alert in the Alerts feed, the same pipeline a real attacker
                would trip. That alert always needs human approval before anything happens - deny it; approving it
                would isolate airdr-target for no reason.
              </div>
              <div className="card">
                <h3 className="rule">Add a decoy file</h3>
                <HoneyFileForm />
              </div>
            </>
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
                    {/* Date, not just time - the rest of this app (AlertsPage's
                        own created_at column) already shows both via
                        toLocaleString(); this list was the odd one out,
                        showing time alone with no date to tell "today" from
                        "last week" apart. */}
                    <time>{new Date(action.created_at).toLocaleString()}</time>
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
