"""
Cross-host "campaign" correlation tests (task 4.7; planning/
task-breakdown.md S4.7).

Distinct from test_aicm.py's own correlation tests: those cover the
existing (entity, host, time-window) grouping into ONE case.  These cover
the grouping layer ABOVE that - linking SEPARATE cases (different
entities/hosts, no shared time window) into one campaign_id via a shared
threat_intel_indicator or honeyfile_path in each case's own `context`.

No live OpenSearch access - InMemoryCaseStore only, matching every other
AICM test's own convention.
"""

from __future__ import annotations

from backend.aicm import InMemoryCaseStore, open_or_update_case


def test_two_cases_sharing_threat_intel_indicator_form_a_campaign():
    store = InMemoryCaseStore()
    first = open_or_update_case(
        "airdr-target:1", "airdr-target", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-01T00:00:00+00:00",
    )
    assert first.campaign_id is None  # a single case is never itself a campaign

    second = open_or_update_case(
        "sse-test-host:2", "sse-test-host", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-05T12:00:00+00:00",  # different entity/host, far outside the 24h window
    )

    assert second.campaign_id is not None
    # the first case is retroactively seeded into the same campaign
    refreshed_first = store.get(first.case_id)
    assert refreshed_first.campaign_id == second.campaign_id


def test_two_cases_sharing_honeyfile_path_form_a_campaign():
    store = InMemoryCaseStore()
    first = open_or_update_case(
        "airdr-target:1", "airdr-target", {"risk_tier": "critical"}, playbook_id="PB-04",
        context={"honeyfile_path": "/srv/finance/Q3_2026_Payroll_Master.xlsx"},
        store=store, now="2026-10-01T00:00:00+00:00",
    )
    second = open_or_update_case(
        "another-host:9", "another-host", {"risk_tier": "critical"}, playbook_id="PB-04",
        context={"honeyfile_path": "/srv/finance/Q3_2026_Payroll_Master.xlsx"},
        store=store, now="2026-10-10T00:00:00+00:00",
    )

    assert second.campaign_id is not None
    assert store.get(first.case_id).campaign_id == second.campaign_id


def test_a_third_case_joins_the_already_formed_campaign_not_a_new_one():
    store = InMemoryCaseStore()
    first = open_or_update_case(
        "airdr-target:1", "airdr-target", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-01T00:00:00+00:00",
    )
    second = open_or_update_case(
        "sse-test-host:2", "sse-test-host", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-05T12:00:00+00:00",
    )
    third = open_or_update_case(
        "third-host:3", "third-host", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-11T00:00:00+00:00",
    )

    assert third.campaign_id == second.campaign_id
    assert store.get(first.case_id).campaign_id == second.campaign_id
    # exactly one campaign exists, not three independent ones
    campaign_ids = {c.campaign_id for c in store.all()}
    assert campaign_ids == {second.campaign_id}


def test_no_shared_indicator_stays_campaign_less():
    store = InMemoryCaseStore()
    open_or_update_case(
        "airdr-target:1", "airdr-target", {"risk_tier": "medium"}, playbook_id="PB-02",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-01T00:00:00+00:00",
    )
    second = open_or_update_case(
        "sse-test-host:2", "sse-test-host", {"risk_tier": "medium"}, playbook_id="PB-02",
        context={"threat_intel_indicator": "203.0.113.55"},  # unrelated indicator
        store=store, now="2026-10-02T00:00:00+00:00",
    )

    assert second.campaign_id is None


def test_threat_intel_indicator_takes_priority_over_honeyfile_path():
    """A's indicator matches C; B's honeyfile_path also happens to match C.
    Priority order (threat_intel_indicator checked first) means C links to
    A's campaign, not a coincidental honeyfile_path-based link to B."""
    store = InMemoryCaseStore()
    case_a = open_or_update_case(
        "host-a:1", "host-a", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-01T00:00:00+00:00",
    )
    open_or_update_case(
        "host-b:2", "host-b", {"risk_tier": "critical"}, playbook_id="PB-04",
        context={"honeyfile_path": "/srv/finance/shared.xlsx"},
        store=store, now="2026-10-02T00:00:00+00:00",
    )
    case_c = open_or_update_case(
        "host-c:3", "host-c", {"risk_tier": "high"}, playbook_id="PB-03",
        context={
            "threat_intel_indicator": "198.51.100.7",  # matches A
            "honeyfile_path": "/srv/finance/shared.xlsx",  # also matches B
        },
        store=store, now="2026-10-03T00:00:00+00:00",
    )

    refreshed_a = store.get(case_a.case_id)
    assert case_c.campaign_id == refreshed_a.campaign_id
    assert refreshed_a.campaign_id is not None


def test_already_campaigned_case_is_not_relinked_by_a_later_merge():
    """Once a case belongs to a campaign, a later same-entity/host merge
    (open_or_update_case()'s existing-case branch) must not attempt to
    re-link it off a newly-added context field, even if that field would
    otherwise match a third, unrelated case."""
    store = InMemoryCaseStore()
    seed = open_or_update_case(
        "host-a:1", "host-a", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-01T00:00:00+00:00",
    )
    linked = open_or_update_case(
        "host-b:2", "host-b", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-01T01:00:00+00:00",
    )
    assert linked.campaign_id is not None
    original_campaign = linked.campaign_id

    # an unrelated third case exists with a different indicator
    open_or_update_case(
        "host-c:3", "host-c", {"risk_tier": "medium"}, playbook_id="PB-02",
        context={"threat_intel_indicator": "203.0.113.55"},
        store=store, now="2026-10-01T02:00:00+00:00",
    )

    # a second trigger for the SAME entity/host as `linked`, within the
    # correlation window, now carrying the third case's indicator - must
    # NOT steal `linked` into case-c's campaign (it has none anyway here),
    # and must not clear its existing campaign_id either.
    merged = open_or_update_case(
        "host-b:2", "host-b", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "203.0.113.55"},
        store=store, now="2026-10-01T01:30:00+00:00",
    )

    assert merged.case_id == linked.case_id
    assert merged.campaign_id == original_campaign


def test_existing_case_without_a_link_acquires_a_campaign_on_a_later_merge():
    """A case created with no linking field at all can still join a
    campaign later, once a same-entity/host merge brings in a context
    field that matches a separate, already-existing case."""
    store = InMemoryCaseStore()
    other = open_or_update_case(
        "host-x:9", "host-x", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-01T00:00:00+00:00",
    )
    first = open_or_update_case(
        "host-y:1", "host-y", {"risk_tier": "medium"}, playbook_id="PB-02",
        store=store, now="2026-10-02T00:00:00+00:00",  # no context at all
    )
    assert first.campaign_id is None

    merged = open_or_update_case(
        "host-y:1", "host-y", {"risk_tier": "high"}, playbook_id="PB-03",
        context={"threat_intel_indicator": "198.51.100.7"},
        store=store, now="2026-10-02T00:30:00+00:00",  # same entity/host, within window
    )

    assert merged.case_id == first.case_id
    assert merged.campaign_id == store.get(other.case_id).campaign_id
    assert merged.campaign_id is not None
