"""
Honey Files status tests (task B1.3). StaticHoneyFileReader never
touches the filesystem/SSH - see backend/honeyfiles.py's own module
docstring for the real production incident (a prior SSH-probing
implementation was setting off the honeypot it was meant to report on)
that is why.
"""

from __future__ import annotations

from backend.honeyfiles import (
    KNOWN_HONEYFILE_PATHS,
    STATIC_HONEYFILES_DEPLOYED_AT,
    StaticHoneyFileReader,
    load_custom_honeyfiles,
    remove_custom_honeyfile,
    save_custom_honeyfile,
)


def test_reports_every_known_path_as_present(tmp_path):
    # custom_registry_path=<isolated tmp_path> - real incident, 2026-10-29:
    # this test used to call StaticHoneyFileReader() with no override at
    # all, silently reading the REAL default backend/custom_honeyfiles.json
    # (create_app()'s own docstring already warns every test must avoid
    # exactly this). Passed locally (no such file in a dev sandbox) but
    # failed live on airdr-detect's real deploy pre-restart test run the
    # moment a real custom honeyfile actually existed there - correctly
    # aborting that deploy rather than restarting onto a broken state.
    results = StaticHoneyFileReader(custom_registry_path=tmp_path / "custom_honeyfiles.json").list_honeyfiles()
    assert len(results) == len(KNOWN_HONEYFILE_PATHS)
    assert all(r["present"] is True for r in results)
    assert {r["path"] for r in results} == set(KNOWN_HONEYFILE_PATHS)


def test_every_static_entry_carries_the_real_iac_deploy_date(tmp_path):
    results = StaticHoneyFileReader(custom_registry_path=tmp_path / "custom_honeyfiles.json").list_honeyfiles()
    assert all(r["deployed_at"] == STATIC_HONEYFILES_DEPLOYED_AT for r in results)


def test_missing_custom_registry_file_is_an_empty_list(tmp_path):
    assert load_custom_honeyfiles(tmp_path / "does_not_exist.json") == []


def test_save_then_load_custom_honeyfile_roundtrips(tmp_path):
    registry_path = tmp_path / "custom_honeyfiles.json"
    save_custom_honeyfile("/srv/finance/new_decoy.xlsx", "2026-10-29T12:00:00+00:00", registry_path)

    assert load_custom_honeyfiles(registry_path) == [
        {"path": "/srv/finance/new_decoy.xlsx", "deployed_at": "2026-10-29T12:00:00+00:00"}
    ]


def test_custom_honeyfiles_are_merged_into_list_honeyfiles(tmp_path):
    registry_path = tmp_path / "custom_honeyfiles.json"
    save_custom_honeyfile("/srv/finance/new_decoy.xlsx", "2026-10-29T12:00:00+00:00", registry_path)

    results = StaticHoneyFileReader(custom_registry_path=registry_path).list_honeyfiles()

    assert len(results) == len(KNOWN_HONEYFILE_PATHS) + 1
    custom = next(r for r in results if r["path"] == "/srv/finance/new_decoy.xlsx")
    assert custom == {
        "path": "/srv/finance/new_decoy.xlsx",
        "present": True,
        "deployed_at": "2026-10-29T12:00:00+00:00",
        "source": "custom",
    }


def test_static_entries_are_marked_source_static(tmp_path):
    results = StaticHoneyFileReader(custom_registry_path=tmp_path / "custom_honeyfiles.json").list_honeyfiles()
    assert all(r["source"] == "static" for r in results)


def test_remove_custom_honeyfile_removes_only_the_matching_entry(tmp_path):
    registry_path = tmp_path / "custom_honeyfiles.json"
    save_custom_honeyfile("/srv/finance/keep.xlsx", "2026-10-29T12:00:00+00:00", registry_path)
    save_custom_honeyfile("/srv/finance/remove.xlsx", "2026-10-29T12:05:00+00:00", registry_path)

    removed = remove_custom_honeyfile("/srv/finance/remove.xlsx", registry_path)

    assert removed is True
    assert load_custom_honeyfiles(registry_path) == [
        {"path": "/srv/finance/keep.xlsx", "deployed_at": "2026-10-29T12:00:00+00:00"}
    ]


def test_remove_custom_honeyfile_returns_false_when_not_found(tmp_path):
    registry_path = tmp_path / "custom_honeyfiles.json"
    save_custom_honeyfile("/srv/finance/keep.xlsx", "2026-10-29T12:00:00+00:00", registry_path)

    removed = remove_custom_honeyfile("/srv/finance/does_not_exist.xlsx", registry_path)

    assert removed is False
    assert len(load_custom_honeyfiles(registry_path)) == 1
