"""
Dashboard authentication/authorization (task "detection feed endpoint
B0.5"; planning/dashboard-implementation-task-breakdown.md's Open
Decision #1). Checked directly against the real SDD before building
this - not an invented requirement: SDD S9.2 ("Role-based access control
is enforced, allowing SOC analysts to review and override cases, and
allowing the administrator to configure and integrate") and S7.1 ("The
Administrator's pages sit behind the same authentication boundary... Table
7.1 summarises the six top-level pages, the roles that can access them").
Two roles, exactly as the SDD names them: `"analyst"` and
`"administrator"`.

**Scope boundary, disclosed**: this protects the DASHBOARD-facing routes
only (the ones a human analyst/administrator session calls) - it does
NOT extend to `/api/arm/trigger` or `/api/ingest/raw-alert`, which are
service-to-service calls from Wazuh active-response scripts on
`airdr-siem`, not human sessions. The SDD's own Table 7.1 only lists
human-facing GET/POST pages under this authentication boundary; gating
the active-response ingestion paths behind a human JWT would break the
live detection pipeline for no security benefit (those paths already
rely on network-level trust - the same private LAN every other
service-to-service call in this project already relies on, e.g.
`arm-trigger.py`'s own unauthenticated POST). See `backend/app.py`'s own
route-by-route comments for exactly which routes are gated.

**Session mechanism**: JWT (stateless) - a decoupled React frontend
calling a Flask API is the standard shape for this, and a stateless
token means this process can be restarted or (eventually) scaled to more
than one worker with no shared session store to keep in sync. The one
real cost: a token issued before a `JWT_SECRET_KEY` rotation becomes
invalid at that moment - acceptable (matches this project's own existing
tolerance for "a credential rotation invalidates what depended on the
old value," already true everywhere OpenSearch credentials are rotated).

**User storage**: a local YAML file (`backend/users.yml`), matching
`critical_assets.yml`'s existing convention exactly (`arm.py`'s
`load_allow_list()` - same "committed EXAMPLE file for demo/dev, missing
file -> a safe empty default, not a crash" shape). Deliberately NOT a
new OpenSearch-backed store: full admin user-management CRUD is its own,
later, System Control Panel task (task-breakdown.md S5.7 - no Figma
design exists for it yet, see dashboard-vs-backend-gap.md) - this module
only needs to AUTHENTICATE a small, Ansible-provisioned set of known
accounts, not manage them dynamically.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from werkzeug.security import check_password_hash, generate_password_hash

VALID_ROLES = {"analyst", "administrator"}
DEFAULT_USERS_PATH = Path(__file__).resolve().parent / "users.yml"
DEFAULT_TOKEN_EXPIRY_HOURS = 8


@dataclass(frozen=True)
class User:
    username: str
    password_hash: str
    role: str


def hash_password(password: str) -> str:
    """Thin wrapper over werkzeug.security - kept here, not called
    directly at every call site, so this module is the one place that
    owns "how AI-RDR hashes a password" (matches this codebase's general
    convention of a thin wrapper around a real dependency, e.g.
    actions.now_iso() around datetime)."""
    return generate_password_hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    return check_password_hash(password_hash, password)


class UserStore(ABC):
    """Read-only seam for looking up a known user by username. No
    `put()`/`create()` here deliberately - see this module's own
    docstring for why dynamic user management is explicitly out of scope
    for this task.

    `list_all()` (task-breakdown.md S5.7, System Control Panel) is still
    read-only - it does not loosen that decision, it just exposes the
    same already-loaded data `get()` exposes one record at a time, for
    the Control Panel's Users & Roles tab. Never return `password_hash`
    from any caller of this - see `User`'s own field for why."""

    @abstractmethod
    def get(self, username: str) -> Optional[User]:
        raise NotImplementedError

    @abstractmethod
    def list_all(self) -> List[User]:
        raise NotImplementedError


class InMemoryUserStore(UserStore):
    """Default store when no users.yml exists, and this module's own test
    double (no separate Fake* class - same "InMemory* IS the fake"
    convention InMemoryActionStore/InMemoryDetectionStore already use).
    Starts empty - a fresh checkout with no configured users means nobody
    can log in, the safe (deny-by-default) direction, not an open gate."""

    def __init__(self) -> None:
        self._users: Dict[str, User] = {}

    def add(self, user: User) -> None:
        self._users[user.username] = user

    def get(self, username: str) -> Optional[User]:
        return self._users.get(username)

    def list_all(self) -> List[User]:
        return list(self._users.values())


class YamlUserStore(UserStore):
    """Real store, backed by a local YAML file - loaded ONCE at
    construction (matching `ARM.__init__`'s own `load_allow_list()` call -
    a store for data that changes rarely and is provisioned by Ansible,
    not edited live). Adding a user therefore needs a process restart,
    same operational model `critical_assets.yml` already has."""

    def __init__(self, path: Path) -> None:
        self._users = self._load(path)

    @staticmethod
    def _load(path: Path) -> Dict[str, User]:
        if not path.exists():
            return {}
        with open(path) as f:
            data = yaml.safe_load(f) or {}
        users: Dict[str, User] = {}
        for entry in data.get("users") or []:
            username = entry.get("username")
            role = entry.get("role")
            password_hash = entry.get("password_hash")
            if not username or not password_hash or role not in VALID_ROLES:
                # Skip a malformed entry rather than crash the whole app
                # over one bad line in a hand-edited YAML file.
                continue
            users[username] = User(username=username, password_hash=password_hash, role=role)
        return users

    def get(self, username: str) -> Optional[User]:
        return self._users.get(username)

    def list_all(self) -> List[User]:
        return list(self._users.values())


def issue_token(user: User, secret_key: str, expiry_hours: int = DEFAULT_TOKEN_EXPIRY_HOURS) -> str:
    import jwt  # lazy import - see every Real*/OpenSearch* class's own convention

    now = int(time.time())
    payload = {
        "sub": user.username,
        "role": user.role,
        "iat": now,
        "exp": now + expiry_hours * 3600,
    }
    return jwt.encode(payload, secret_key, algorithm="HS256")


def decode_token(token: str, secret_key: str) -> Optional[Dict[str, Any]]:
    """Never raises - matches this project's across-the-board never-raise
    discipline for anything that can fail on ordinary, expected input
    (an expired token, a token signed with a stale secret after rotation,
    a malformed/tampered string). All of those simply fail auth (return
    None), never a 500."""
    import jwt  # lazy import - see issue_token's own convention

    try:
        return jwt.decode(token, secret_key, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
