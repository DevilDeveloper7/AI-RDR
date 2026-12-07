"""
PB-01 through PB-04, SDD Table 6.4.1c, as ordered sequences over actions.py.

Each playbook is built from a synthetic trigger payload (the same shape
`POST /api/arm/trigger` accepts - see app.py/arm.py): a dict with at least
`host`, plus playbook-specific fields (`process_id`, `target_paths`,
`indicator`/`source_ip`/`source_hash`, `file_path`). Fields not present in a
given trigger are simply skipped (e.g. PB-01 without a `process_id` won't
include a terminate_process step) rather than failing - triggers are
synthetic/hand-crafted in this phase (arm-playbooks-spec.md S4), so playbooks
must tolerate partial payloads.

`Playbook.build_steps(trigger)` returns an ordered list of `PlaybookStep`s;
each step's `run(controller)` calls the matching actions.py function and
returns one result dict. Whether a playbook actually executes automatically
or waits for approval is decided by arm.py's hard-coded approval gate, NOT by
anything in this module - see arm.py's module docstring for why that's
deliberate.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List

from . import actions
from .host_controller import HostController


@dataclass
class PlaybookStep:
    action_name: str
    run: Callable[[HostController], Dict[str, Any]]


@dataclass
class Playbook:
    id: str
    name: str
    build_steps: Callable[[Dict[str, Any]], List[PlaybookStep]]


def _pb01_steps(trigger: Dict[str, Any]) -> List[PlaybookStep]:
    """
    PB-01 - Ransomware Containment (Critical risk / confirmed encryption).

    SDD's literal sequence is "isolate host -> kill process -> lock & snapshot
    predicted directories -> block source -> open case". Taken literally, that
    is a bug: if "isolate" means a full network cutoff, step 2 (a remote
    process kill) becomes impossible - the very channel needed to issue it
    would already be gone. This implementation uses the quarantine-bridge
    fix documented in task-breakdown.md S4.5 and arm-playbooks-spec.md instead:
    `HostController.isolate()` moves the host to a restricted bridge/firewall
    state that still carries the agent control channel, not a full cutoff -
    so kill process (and the lock/snapshot/block steps after it) can still
    reach the host. The *order* below is therefore the same as the SDD's
    table; what changed is what `isolate` means, at the HostController-
    implementation level (see host_controller.py's isolate() docstrings on
    both SSHHostController and ProxmoxHostController).
    """
    host = trigger["host"]
    steps: List[PlaybookStep] = [
        PlaybookStep("isolate_host", lambda c, h=host: actions.isolate_host(c, h)),
    ]

    pid = trigger.get("process_id")
    if pid is not None:
        steps.append(
            PlaybookStep("terminate_process", lambda c, h=host, p=pid: actions.terminate_process(c, h, p))
        )

    for path in trigger.get("target_paths", []) or []:
        steps.append(PlaybookStep("lock_directory", lambda c, h=host, p=path: actions.lock_directory(c, h, p)))

    steps.append(PlaybookStep("snapshot_target", lambda c, h=host: actions.snapshot_target(c, h)))

    source = trigger.get("source_ip") or trigger.get("source_hash") or trigger.get("indicator")
    if source:
        steps.append(
            PlaybookStep("block_ip_hash", lambda c, h=host, v=source: actions.block_ip_hash(c, h, v))
        )

    # task 4.7 Phase B: thread fuse()'s own `indicator` field (set only when
    # a real threat-intel match fired - PB-01 is the ML+threat-intel
    # "critical" tier) into AICM's campaign-linking context. `source` above
    # may also fall back to source_ip/source_hash for the block_ip_hash step
    # - campaign linking deliberately uses `indicator` specifically (the
    # verified threat-intel IOC), not that broader fallback.
    indicator = trigger.get("indicator")
    context = {"threat_intel_indicator": indicator} if indicator else None

    steps.append(
        PlaybookStep(
            "notify_and_open_case",
            lambda c, h=host, ctx=context: actions.notify_and_open_case(
                c, h, "PB-01 Ransomware Containment triggered", priority="critical", context=ctx
            ),
        )
    )
    return steps


def _pb02_steps(trigger: Dict[str, Any]) -> List[PlaybookStep]:
    """
    PB-02 - Suspicious Behaviour (Medium risk / ML anomaly).

    SDD sequence: "back up predicted targets -> throttle process ->
    prioritised alert -> await confirmation".

    Two scope notes:
    - "Throttle process" is not one of Table 6.4.1b's 8 atomic actions. It's
      mapped onto `update_policy` here (pushing a resource-throttling rule)
      rather than `terminate_process`, since throttling deliberately keeps the
      process alive - killing it would make this playbook indistinguishable
      from PB-01/03's containment actions, which is wrong for a Medium-risk,
      not-yet-confirmed anomaly.
    - "Await confirmation" is not an atomic action either - it's the resulting
      case state after the 3 actions below run (this playbook auto-executes
      per arm.py's hard-coded gate, then the opened case sits for analyst
      review). AICM (task 4.6) would model that case-state transition;
      it isn't built yet, so there's no 4th step to call here.
    """
    host = trigger["host"]
    pid = trigger.get("process_id")
    # task 4.7 Phase B: PB-02 fires on fuse()'s medium tier (ML-above-
    # threshold, no threat-intel match, by the corroboration table's own
    # definition) - `indicator` is only ever set when a match fired, so
    # there is genuinely no campaign-linking field available here. No
    # `context=` passed - considered, not missed.
    return [
        PlaybookStep("snapshot_target", lambda c, h=host: actions.snapshot_target(c, h)),
        PlaybookStep(
            "update_policy",
            lambda c, h=host, p=pid: actions.update_policy(c, h, f"throttle_process:{p}"),
        ),
        PlaybookStep(
            "notify_and_open_case",
            lambda c, h=host: actions.notify_and_open_case(
                c, h, "PB-02 Suspicious Behaviour - prioritised alert", priority="medium"
            ),
        ),
    ]


def _pb03_steps(trigger: Dict[str, Any]) -> List[PlaybookStep]:
    """PB-03 - Known-Bad Indicator (High risk / X-Force hit).
    SDD sequence: "block IP/hash -> quarantine file -> isolate host -> notify
    analyst" - implemented in that literal order (no ordering bug here, since
    nothing after isolate needs the pre-isolation network state)."""
    host = trigger["host"]
    steps: List[PlaybookStep] = []

    indicator = trigger.get("indicator") or trigger.get("source_ip") or trigger.get("source_hash")
    if indicator:
        steps.append(
            PlaybookStep("block_ip_hash", lambda c, h=host, v=indicator: actions.block_ip_hash(c, h, v))
        )

    file_path = trigger.get("file_path")
    if file_path:
        steps.append(
            PlaybookStep("quarantine_file", lambda c, h=host, p=file_path: actions.quarantine_file(c, h, p))
        )

    # task 4.7 Phase B: PB-03's own `indicator` (same value already used for
    # block_ip_hash above - this IS the real threat-intel match for this
    # playbook) threaded into AICM's campaign-linking context.
    context = {"threat_intel_indicator": indicator} if indicator else None

    steps.append(PlaybookStep("isolate_host", lambda c, h=host: actions.isolate_host(c, h)))
    steps.append(
        PlaybookStep(
            "notify_and_open_case",
            lambda c, h=host, ctx=context: actions.notify_and_open_case(
                c, h, "PB-03 Known-Bad Indicator triggered", priority="high", context=ctx
            ),
        )
    )
    return steps


def _pb04_steps(trigger: Dict[str, Any]) -> List[PlaybookStep]:
    """PB-04 - Honey-File Trigger (any honey-file access; deterministic,
    highest confidence). SDD sequence: "immediate isolation -> open
    high-priority case".

    Task "wire-honeyfile-into-fusion" (2026-11-11; task-breakdown.md
    "Remaining pipeline gaps" item 11, Final Detection Architecture doc):
    `isolate_host` is no longer unconditional. `arm.py`'s `handle_trigger()`
    now runs every honey-file trigger through `risk_fusion.
    final_detection_model()` (honey-file carries no PID of its own, so the
    strongest it can ever produce alone is a "possible_link", never
    "confirmed_same_process" - see that function's own docstring) and
    stamps the verdict onto `trigger["detection_model"]` BEFORE
    `build_steps()` is called. Only `containment_eligible=True` gets the
    isolate step; otherwise this still opens a high-priority case (nothing
    is silently dropped), just without automatic containment.

    `detection_model` being entirely ABSENT (not merely containment_eligible
    being False) is the explicit backward-compat case: a caller that never
    threads it through at all (a direct `select_playbook()`/`build_steps()`
    call bypassing `ARM.handle_trigger()`, or any pre-this-task historical
    ActionRecord being re-rendered) gets the exact unconditional-isolate
    behavior this playbook always had - mirrors `effective_risk_tier()`'s
    own identical fallback, deliberately kept consistent with it."""
    host = trigger["host"]
    # task 4.7 Phase B: the real Wazuh active-response payload
    # (`setup_airdr_arm_active_response.yml`) sets `file_path` when the
    # triggering alert carried one - threaded into AICM's campaign-linking
    # context as `honeyfile_path` (this codebase's real field name; see
    # backend/aicm.py's CAMPAIGN_LINK_FIELDS docstring for why it isn't
    # called `decoy_id`).
    file_path = trigger.get("file_path")
    context = {"honeyfile_path": file_path} if file_path else None

    detection_model = trigger.get("detection_model")
    if detection_model is None:
        containment_eligible = True  # backward-compat fallback, see docstring
    else:
        containment_eligible = bool(detection_model.get("containment_eligible"))

    steps: List[PlaybookStep] = []
    if containment_eligible:
        steps.append(PlaybookStep("isolate_host", lambda c, h=host: actions.isolate_host(c, h)))

    priority = "critical" if containment_eligible else "high"
    message = (
        "PB-04 Honey-File Trigger - high-priority case opened"
        if containment_eligible
        else "PB-04 Honey-File Trigger - case opened, no PID correlation (no automatic containment)"
    )
    steps.append(
        PlaybookStep(
            "notify_and_open_case",
            lambda c, h=host, ctx=context, msg=message, p=priority: actions.notify_and_open_case(
                c, h, msg, priority=p, context=ctx
            ),
        )
    )
    return steps


PB_01 = Playbook(id="PB-01", name="Ransomware Containment", build_steps=_pb01_steps)
PB_02 = Playbook(id="PB-02", name="Suspicious Behaviour", build_steps=_pb02_steps)
PB_03 = Playbook(id="PB-03", name="Known-Bad Indicator", build_steps=_pb03_steps)
PB_04 = Playbook(id="PB-04", name="Honey-File Trigger", build_steps=_pb04_steps)

PLAYBOOKS: Dict[str, Playbook] = {p.id: p for p in (PB_01, PB_02, PB_03, PB_04)}
