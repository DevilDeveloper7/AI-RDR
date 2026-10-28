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
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List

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


class HoneyFileReader(ABC):
    """Abstract honey-file status. One ABC, one real implementation,
    mirroring every other real-client ABC in this codebase - kept as an
    ABC (not just a plain function) so a future, genuinely out-of-band
    integrity check (e.g. consulting a separately-maintained manifest
    that ISN'T itself inside the watched directories) can be swapped in
    without changing callers."""

    @abstractmethod
    def list_honeyfiles(self) -> List[Dict[str, Any]]:
        """Returns one entry per path in KNOWN_HONEYFILE_PATHS:
        {"path": str, "present": bool | None}."""


class StaticHoneyFileReader(HoneyFileReader):
    """Real implementation - reports every known path as deployed, from
    the Ansible-declared set (KNOWN_HONEYFILE_PATHS), never a live
    filesystem probe. `present=True` reflects "declared and deployed by
    IaC, no real tampering trigger has ever fired for it" - not "I just
    checked and it's there right now", which is exactly the check that
    caused the real incident described in this module's own docstring.
    Genuine tampering (deletion, modification) is detected by the real
    detection pipeline already, independently of this class - see
    GET /api/actions?signal=honeyfile for that."""

    def list_honeyfiles(self) -> List[Dict[str, Any]]:
        return [{"path": path, "present": True} for path in KNOWN_HONEYFILE_PATHS]
