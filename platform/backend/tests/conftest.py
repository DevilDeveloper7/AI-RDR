import pytest

from backend.arm import ARM
from backend.tests.fakes import FakeHostController


@pytest.fixture
def controller() -> FakeHostController:
    return FakeHostController()


@pytest.fixture
def arm(tmp_path, controller) -> ARM:
    """A fresh ARM instance per test, with the audit log/allow-list pointed at
    tmp_path so tests never touch the real backend/audit_log.jsonl or
    backend/critical_assets.yml."""
    return ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit_log.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",  # doesn't exist -> empty allow-list
    )
