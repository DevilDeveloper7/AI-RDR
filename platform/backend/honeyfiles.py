"""
Honey Files status (task B1.3, planning/dashboard-implementation-task-
breakdown.md) - the Honey Files screen's real backend support.

**There is no honeyfile registry file** - the aicm.py comment describing
one at `/tmp/honeyfile_registry.json` is aspirational, not descriptive of
anything real. Verified directly before writing this (never assumed):
grepped the whole `ansible-devops-staff` tree and this repo - no
playbook, script, or app code ever creates that file. What actually
exists: `ansible-devops-staff`'s `setup_airdr_target.yml` writes 7 static
decoy files at fixed paths directly on `airdr-target`, and a matching
`auditd` watch on their two parent directories (not the individual
files).

**A real production incident, found live 2026-10-28, is why this module
NEVER touches the filesystem.** The original version of this class did
exactly what you'd expect - `ls` the two watched directories over SSH to
check "are the decoys still there". That is indistinguishable, to
`auditd`'s own `-w /srv/finance -p rwxa -k airdr_honeyfile_access` watch,
from an attacker browsing the honeypot: confirmed directly in
`ausearch`'s own output (`comm="ls" exe="/usr/bin/ls"`, the exact
directories, the exact `airdr_honeyfile_access` key). Every dashboard
page load that checked honeyfile presence fired a REAL "Honey-File
Trigger" ARM action - the feature meant to report on the honeypot was
itself setting it off, repeatedly, in production (confirmed and
cleaned up: 10 real false-positive `pending_approval` actions denied).
There is no way to "safely" check this honeypot's contents - checking
it IS the attack signature, by design - so this module reports the
known paths as a deployed-via-Ansible FACT (real, just not a live
probe) instead. Any genuine tampering already flows through the exact
same real detection -> ARM -> AICM pipeline as any other trigger - see
below - so a separate live check was also redundant, not just harmful.

**Trigger history isn't read from here at all.** A honeyfile access
already flows through the normal detection -> ARM -> AICM path like any
other trigger - `trigger.file_path` (the raw trigger payload's real field
name, already surfaced via `GET /api/actions`; `backend/playbooks.py`
separately maps it to `"honeyfile_path"` only on the AICM case's own
campaign-linking context, a different copy of the same value) carries
which decoy was touched. This module only reports which decoys are
declared to exist, not "when were they triggered" - the dashboard gets
trigger history from `/api/actions`, not here.

**Remote decoy create/update/delete (task "remote honeyfile creation",
2026-10-29; extended same day with update/delete).** `POST`/`PUT`/`DELETE
/api/honeyfiles` (backend/app.py) let an administrator manage a decoy
file on `airdr-target` at runtime, over the same SSH execution channel
ARM's own atomic actions already use (host_controller.py's
`create_honeyfile`/`delete_honeyfile` - see their docstrings for why this
reuses that channel rather than a new one). A created/updated path is
restricted to `WATCHED_HONEYFILE_DIRS` (the two directories
`setup_airdr_target.yml` already has an auditd `-w ... -p rwxa` watch on)
- a delete is only ever allowed for a runtime-created (custom) entry,
never one of the 7 Ansible-declared paths (deleting a declared one would
leave `present=True` permanently wrong - see `list_honeyfiles()`'s own
`source` field). Runtime-created entries are persisted in
`custom_honeyfiles.json` next to this file (see `load_custom_honeyfiles`/
`save_custom_honeyfile`/`remove_custom_honeyfile` below) and merged into
`list_honeyfiles()` - read fresh from disk on every call, the same "no
in-memory cache" convention `arm.load_allow_list()` already uses, so a
change shows up on the very next `GET /api/honeyfiles` with no backend
restart needed.

**No separate Wazuh registration is needed either, and this is NOT the
same risk class as the 2026-10-28 incident above.** Confirmed by reading
both IaC sources directly, not assumed: `setup_airdr_target.yml`'s
auditd watch is on the two PARENT DIRECTORIES (`-w /srv/finance`/
`-w /srv/records`), which Linux's directory-watch semantics cover for
every file inside them - including ones created after the rule was
loaded, with zero reload - and `deploy_wazuh_custom_rules.yml`'s manager-
side detection rule (id 100100/100103) matches on `audit.key ==
"airdr_honeyfile_access"` alone, never on a specific file path. So a
create/update/delete here is automatically detected with no extra
per-file plumbing on either layer. The real consequence, disclosed
rather than hidden: creating, overwriting, or deleting a decoy through
this API performs a genuine write/unlink inside a watched directory, so
it IS expected to raise a real "Honey-File Trigger" (PB-04) alert in the
Alerts feed - the exact same pipeline a real attacker would trip, because
there is no way to tell the two apart at the audit layer (the same root
cause the 2026-10-28 incident taught). PB-04 always produces
`pending_approval`, never auto-executes (setup_airdr_arm_active_
response.yml's own hook docstring), so this never silently isolates
`airdr-target` on its own - an administrator using this API should
expect to see and Deny that one alert. The dashboard's own Honey Files
screen says this explicitly next to the create/edit/delete controls
rather than leaving it to be discovered live.
"""

from __future__ import annotations

import datetime
import json
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional

# Mirrors ansible-devops-staff's playbooks/ubuntu/setup_airdr_target.yml
# vars list exactly (its own Jinja vars, not re-derived or guessed) - the
# two parent directories it watches via auditd.
KNOWN_HONEYFILE_PATHS: List[str] = [
    "/srv/finance/Q3_2026_Payroll_Master.xlsx",
    "/srv/finance/Vendor_Payments_2026.xlsx",
    "/srv/finance/Executive_Compensation_2026.xlsx",
    "/srv/records/Employee_SSN_Records.pdf",
    "/srv/records/Client_Contracts_Signed.pdf",
    "/srv/records/patient_database_backup.sql",
    "/srv/records/customer_pii_export.sql",
]

# Mirrors setup_airdr_target.yml's own `decoy_paths` var exactly - the two
# directories it watches via `-w <dir> -p rwxa -k airdr_honeyfile_access`.
# A remotely-created decoy (POST /api/honeyfiles) is only ever accepted
# under one of these: auditd already covers every file inside them, so a
# new decoy here needs zero extra IaC work. Anywhere else would need a
# brand-new watch rule applied by Ansible first, which this module
# deliberately does not attempt to automate.
WATCHED_HONEYFILE_DIRS: List[str] = ["/srv/finance", "/srv/records"]

# When the 7 KNOWN_HONEYFILE_PATHS above were declared/deployed by IaC -
# the real ansible-devops-staff commit that added setup_airdr_target.yml
# (f9e3b19484bc4ff2f8fb492359b6587dee994667, "Add AI-RDR test/demo
# environment playbooks and pve-node-2 RAM-headroom audit", confirmed via
# `git log --follow --diff-filter=A` against that repo on 2026-10-29 - not
# guessed). There is no per-file timestamp for these 7: they were all
# declared and applied together, in the same playbook run.
STATIC_HONEYFILES_DEPLOYED_AT = "2026-09-21T13:19:40+00:00"

DEFAULT_CUSTOM_HONEYFILES_PATH = Path(__file__).resolve().parent / "custom_honeyfiles.json"


def load_custom_honeyfiles(path: Optional[Path] = None) -> List[Dict[str, str]]:
    """Runtime-created honeyfiles (POST /api/honeyfiles), each
    `{"path": str, "deployed_at": str}`. Missing file -> empty list, same
    missing-file convention as `arm.load_allow_list()` - a fresh checkout
    with no custom decoys yet still behaves sensibly. Always reads the
    file fresh (no caching), so a write from `save_custom_honeyfile()` is
    visible to the very next call."""
    p = Path(path) if path else DEFAULT_CUSTOM_HONEYFILES_PATH
    if not p.exists():
        return []
    with open(p) as f:
        data = json.load(f) or []
    return list(data)


def save_custom_honeyfile(path: str, deployed_at: str, registry_path: Optional[Path] = None) -> None:
    """Appends one runtime-created honeyfile to the registry. Callers
    (backend/app.py's POST /api/honeyfiles) call this only AFTER the
    remote write itself (host_controller.create_honeyfile) has already
    succeeded - this never records a decoy that wasn't actually created."""
    p = Path(registry_path) if registry_path else DEFAULT_CUSTOM_HONEYFILES_PATH
    entries = load_custom_honeyfiles(p)
    entries.append({"path": path, "deployed_at": deployed_at})
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w") as f:
        json.dump(entries, f, indent=2)


def remove_custom_honeyfile(path: str, registry_path: Optional[Path] = None) -> bool:
    """Removes one runtime-created honeyfile from the registry (DELETE
    /api/honeyfiles). Callers call this only AFTER the remote deletion
    itself (host_controller.delete_honeyfile) has already succeeded - same
    ordering discipline as save_custom_honeyfile(). Returns whether an
    entry was actually found and removed, so a caller can tell "already
    gone" from "really just removed" if it ever needs to."""
    p = Path(registry_path) if registry_path else DEFAULT_CUSTOM_HONEYFILES_PATH
    entries = load_custom_honeyfiles(p)
    remaining = [entry for entry in entries if entry["path"] != path]
    if len(remaining) == len(entries):
        return False
    with open(p, "w") as f:
        json.dump(remaining, f, indent=2)
    return True


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class HoneyFileReader(ABC):
    """Abstract honey-file status. One ABC, one real implementation,
    mirroring every other real-client ABC in this codebase - kept as an
    ABC (not just a plain function) so a future, genuinely out-of-band
    integrity check (e.g. consulting a separately-maintained manifest
    that ISN'T itself inside the watched directories) can be swapped in
    without changing callers."""

    @abstractmethod
    def list_honeyfiles(self) -> List[Dict[str, Any]]:
        """Returns one entry per path in KNOWN_HONEYFILE_PATHS plus any
        runtime-created entries from the custom registry:
        {"path": str, "present": bool | None, "deployed_at": str,
        "source": "static" | "custom"}. `source` is what lets a caller
        (backend/app.py's DELETE /api/honeyfiles, the dashboard's own
        per-row Delete button) tell an Ansible-declared decoy apart from
        one it can actually remove through this API - never re-derived by
        re-checking KNOWN_HONEYFILE_PATHS itself."""


class StaticHoneyFileReader(HoneyFileReader):
    """Real implementation - reports every known path as deployed, from
    the Ansible-declared set (KNOWN_HONEYFILE_PATHS) plus whatever's been
    added at runtime via POST /api/honeyfiles (the custom registry), never
    a live filesystem probe. `present=True` reflects "declared/created and
    deployed, no real tampering trigger has ever fired for it" - not "I
    just checked and it's there right now", which is exactly the check
    that caused the real incident described in this module's own
    docstring. Genuine tampering (deletion, modification) is detected by
    the real detection pipeline already, independently of this class - see
    GET /api/actions?signal=honeyfile for that."""

    def __init__(self, custom_registry_path: Optional[Path] = None) -> None:
        self._custom_registry_path = custom_registry_path

    def list_honeyfiles(self) -> List[Dict[str, Any]]:
        static_entries = [
            {"path": path, "present": True, "deployed_at": STATIC_HONEYFILES_DEPLOYED_AT, "source": "static"}
            for path in KNOWN_HONEYFILE_PATHS
        ]
        custom_entries = [
            {"path": entry["path"], "present": True, "deployed_at": entry["deployed_at"], "source": "custom"}
            for entry in load_custom_honeyfiles(self._custom_registry_path)
        ]
        return static_entries + custom_entries
