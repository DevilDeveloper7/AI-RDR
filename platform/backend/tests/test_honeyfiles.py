"""
Honey Files status tests (task B1.3). StaticHoneyFileReader never
touches the filesystem/SSH - see backend/honeyfiles.py's own module
docstring for the real production incident (a prior SSH-probing
implementation was setting off the honeypot it was meant to report on)
that is why.
"""

from __future__ import annotations

from backend.honeyfiles import KNOWN_HONEYFILE_PATHS, StaticHoneyFileReader


def test_reports_every_known_path_as_present():
    results = StaticHoneyFileReader().list_honeyfiles()
    assert len(results) == len(KNOWN_HONEYFILE_PATHS)
    assert all(r["present"] is True for r in results)
    assert {r["path"] for r in results} == set(KNOWN_HONEYFILE_PATHS)
