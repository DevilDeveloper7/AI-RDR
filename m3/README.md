# AI-RDR — Module 3: Adaptive Deception and Honeyfile Monitoring

**Project:** AI-RDR — AI-Driven Ransomware Detection and Response
**Subject:** CSIT321 Capstone Project · University of Wollongong in Dubai (UOWD) · Team 6
**Module:** M3 — Deception and Honeyfile Detection
**Platform:** Linux only (uses the kernel `inotify` API; does not run on Windows or macOS)

---

## Table of Contents

1. [Module Overview](#1-module-overview)
2. [Implemented Features](#2-implemented-features)
3. [Module Architecture](#3-module-architecture)
4. [Repository and Directory Structure](#4-repository-and-directory-structure)
5. [Prerequisites and Dependencies](#5-prerequisites-and-dependencies)
6. [Installation Instructions](#6-installation-instructions)
7. [Configuration Parameters](#7-configuration-parameters)
8. [Running the Adaptive Honeyfile Generator](#8-running-the-adaptive-honeyfile-generator)
9. [Running the Honeyfile Monitoring Service](#9-running-the-honeyfile-monitoring-service)
10. [Practical Usage Examples](#10-practical-usage-examples)
11. [Automated Testing Instructions](#11-automated-testing-instructions)
12. [Expected Outputs and Alert Formats](#12-expected-outputs-and-alert-formats)
13. [Integration with the AI-RDR Platform](#13-integration-with-the-ai-rdr-platform)
14. [Troubleshooting](#14-troubleshooting)
15. [Known Limitations](#15-known-limitations)
16. [Module Author and Contribution](#16-module-author-and-contribution)

---

## 1. Module Overview

Module 3 (M3) is the deception and honeyfile-detection component of AI-RDR. It plants
decoy files ("honeyfiles") in monitored directories and watches them with the Linux
kernel `inotify` API. Because no legitimate *user* has any reason to open, modify, delete,
rename or move a decoy, **an interaction with a decoy is a signal of potentially suspicious
activity**.

This signal is not definitive. Legitimate automated processes — for example antivirus
scanners, backup agents and file-indexing/search services — may traverse or read files
across a directory and can therefore touch a decoy without any malicious intent. The
module's false-positive rate has not been experimentally quantified, so a decoy interaction
should be treated as potentially suspicious rather than as confirmed unauthorised activity.
Placing decoys in dedicated bait directories that such tools can be configured to skip
reduces the chance of a benign trigger.

M3 performs two distinct jobs:

- **Adaptive decoy generation** — it profiles the real files already present in a target
  directory and synthesises decoys that blend in by filename style, extension, size and
  timestamp, producing structurally valid `.pdf`, `.docx`, `.xlsx` and text files.
- **Honeyfile monitoring** — it watches the decoys and raises a classified alert
  (READ, WRITE, DELETE, RENAME, MOVE_OUT or MOVE_IN) on first interaction, with
  operation-aware de-duplication and a persistent registry that tracks each decoy's
  lifecycle.

M3 **reports** that a decoy was touched. By design it does **not** decide on its own that
a process is ransomware, and it **cannot name the responsible process** — the Linux
`inotify` API provides no process identifier (PID). Process attribution and automated
response belong to the integrated platform (see [Section 13](#13-integration-with-the-ai-rdr-platform)).

> **Scope note.** This README documents the **standalone M3 module** as delivered in this
> package, and clearly separates it from the **integrated deployment** described in
> [Section 13](#13-integration-with-the-ai-rdr-platform). Features that are design or future
> work are labelled as such and are **not** described as implemented.

---

## 2. Implemented Features

| # | Feature | Description |
|---|---------|-------------|
| 1 | Exact-path decoy registry | Authoritative record of decoys keyed by absolute, symlink-resolved path. Exact-path identity only (a file whose name merely *starts with* a decoy name is not a match). |
| 2 | Atomic, persistent registry | Registry saved as `{"version": 1, "decoys": [...]}` via a temp file + `os.replace`, so a failed write never corrupts the only good copy. A corrupt registry file is preserved (backed up) rather than overwritten. |
| 3 | Metadata-matched decoy generator | Profiles a directory (extensions, size range, mtime range, filename tokens, separator) and generates decoys that match those properties. |
| 4 | Structurally valid decoy formats | `.pdf` (PDF 1.4 with a correct cross-reference table), `.docx` and `.xlsx` (minimal, valid Office Open XML / ECMA-376 ZIP packages), and text formats — not plain text with a fake extension. |
| 5 | READ / WRITE detection | `IN_ACCESS → READ`; `IN_CLOSE_WRITE → WRITE` (one alert per logical write, not per `IN_MODIFY`). |
| 6 | DELETE detection | Deleting a registered decoy raises a `DELETE` alert and marks the decoy inactive while preserving its Decoy ID and history. |
| 7 | RENAME detection | `IN_MOVED_FROM` + `IN_MOVED_TO` correlated by inotify **cookie**; the Decoy ID is preserved and the registry path is updated. |
| 8 | MOVE_OUT / MOVE_IN detection | An unpaired `MOVED_FROM` is reported as `MOVE_OUT` with an honest `"unobservable"` destination; a move back into the tree reactivates the decoy as `MOVE_IN`. |
| 9 | Operation-aware de-duplication | A 5-second cooldown keyed on `(decoy_id, operation)` using a monotonic clock. A burst of the same operation collapses to one alert; a different operation within the window still alerts. Cooldown state is pruned so it cannot grow unboundedly. |
| 10 | Registry ↔ watch synchronisation | Watches are added/removed as decoys change directories; `IN_IGNORED` drops the watch; `IN_Q_OVERFLOW` is detected, warned, and watches are re-synchronised. |
| 11 | Negative control | A non-decoy file in a watched directory raises no alert, demonstrating specificity. |
| 12 | `on_alert` integration hook | `HoneyfileWatcher` accepts an optional `on_alert(alert)` callback — the in-source seam used by the integrated deployment ([Section 13](#13-integration-with-the-ai-rdr-platform)). |

### Not implemented (explicitly out of scope for this module)

- **Process attribution (PID)** — not available from `inotify`; requires correlation with
  M1's audit telemetry in the integrated deployment.
- **Semantic decoy realism / distinguishability evaluation** — decoy *content* is synthetic
  filler; measuring how distinguishable decoys are from real files is a separate,
  approval-gated candidate task and is **not** implemented here.
- **In-module containment** — M3 takes no destructive action. It does not freeze, throttle
  or kill any process. Containment is performed by other platform components
  ([Section 13](#13-integration-with-the-ai-rdr-platform)).

---

## 3. Module Architecture

M3 is organised as three cooperating parts, built incrementally across Checkpoints 1–3,
plus an additive generator:

```
            ┌──────────────────────┐
            │  decoy_generator.py  │   profile a directory → synthesise
            │  (adaptive generator)│   matched, valid decoy files
            └──────────┬───────────┘
                       │ registers each decoy
                       ▼
            ┌──────────────────────┐
            │   decoy_registry.py  │   authoritative record of decoys
            │   (DecoyRegistry)    │   (exact-path identity, atomic save,
            │                      │    lifecycle: deactivate/update_path/
            │                      │    reactivate_moved_in)
            └──────────┬───────────┘
                       │ supplies active decoys + watch dirs
                       ▼
            ┌──────────────────────┐        on_alert(alert)
            │   m3_checkpoint3.py  │ ───────────────────────────►  (integration seam)
            │  (HoneyfileWatcher)  │
            │  inotify event loop: │   raw inotify event → logical
            │  classify, cooldown, │   operation → classified Alert
            │  move/rename/overflow│
            └──────────────────────┘
```

**Raw inotify event → logical operation** (as documented in `m3_checkpoint3.py`):

```
IN_ACCESS                       -> READ
IN_CLOSE_WRITE                  -> WRITE     (one alert per logical write, not per IN_MODIFY)
IN_DELETE (name in watched dir) -> DELETE
IN_MOVED_FROM + IN_MOVED_TO     -> RENAME    (same cookie, both sides observed)
IN_MOVED_FROM only              -> MOVE_OUT  (destination not observable)
IN_MOVED_TO   only              -> MOVE_IN   (source not observable)
```

`IN_OPEN`, `IN_MODIFY`, `IN_CREATE` and `IN_ATTRIB` are treated as low-level noise and are
not security incidents on their own.

The Checkpoint 1/2 source (`decoy_registry.py`, `m3_checkpoint1.py`, `m3_checkpoint2.py`)
is preserved unchanged; Checkpoint 3 and the generator are additive.

---

## 4. Repository and Directory Structure

```
ai-rdr-m3/
├── decoy_registry.py              # DecoyRegistry: exact-path identity, atomic save, lifecycle
├── m3_checkpoint1.py              # Checkpoint 1 — registry + watch setup only (kept for reference)
├── m3_checkpoint2.py              # Checkpoint 2 — persistent READ/WRITE watcher (regression baseline)
├── m3_checkpoint3.py              # Checkpoint 3 — HoneyfileWatcher (production detection logic)
├── decoy_generator.py            # Metadata-matched decoy generator
├── generate_and_watch.py         # Demo runner: generate decoys → save registry → watch
├── test_inotify_overflow_stress.py  # Separate, optional IN_Q_OVERFLOW stress test
├── requirements.txt              # Pinned runtime + optional test-validator dependencies
├── tests/
│   ├── conftest.py               # Shared test harness (drives the real watcher thread)
│   ├── test_regression_cp2.py    # Checkpoint 2 regression suite (M3-UT-001…010)
│   ├── test_checkpoint3.py       # Checkpoint 3 feature suite (M3-UT-011…015 + edge cases)
│   └── test_decoy_generator.py   # Generator suite (profiling, matching, valid formats)
├── README.md                     # This document
├── UBUNTU_DEMO_GUIDE.md          # Step-by-step guide for the Checkpoint 3 watcher demo
├── GENERATOR_UBUNTU_GUIDE.md     # Step-by-step guide for the generator → watch workflow
├── DEMO_EVIDENCE_CHECKLIST.md    # Evidence-capture checklist mapped to M3-UT cases
└── TEST_EXECUTION_REPORT.md      # Results of the last verified test run
```

**Runtime working directories** (created by the programs themselves; disposable):

| Directory | Created by | Purpose |
|-----------|-----------|---------|
| `test_lab/documents/` | `m3_checkpoint3.py` | Placeholder decoys (`report.txt`, `budget.txt`, `notes.txt`) and the control file `real_user_file.txt`. |
| `test_lab/registry.json` | `m3_checkpoint3.py` | Persisted registry for the watcher demo. |
| `demo_lab/documents/` | `generate_and_watch.py` | Sample "real" files plus generated decoys. |
| `demo_lab/registry.json` | `generate_and_watch.py` | Persisted registry for generated decoys. |
| `demo_lab/generation_report.json` | `generate_and_watch.py` | Per-decoy size/floor report. |

---

## 5. Prerequisites and Dependencies

**Operating system:** Linux only. M3 uses the kernel `inotify` API and will not run on
Windows or macOS. Execution evidence is on **Ubuntu 24.04.5 LTS** (development environment);
the project guides state that Ubuntu 22.04 and 24.04 are supported.

**Python (runtime):** The only runtime dependency, `inotify_simple==2.0.1`, requires Python
**≥ 3.6**; the project guide states Python **3.8 or newer** as the supported minimum. The
module has been run on **Python 3.12.3** (owner Ubuntu run) and **Python 3.13.16**
(development environment). The decoy generator itself uses only the Python standard library.
To reproduce the documented test results, use **Python 3.12.3 or 3.13.16** — the versions
those runs were performed on. This is a testing recommendation; it is distinct from the
runtime compatibility floor stated above, which governs ordinary use of the watcher.

### Runtime dependency

| Package | Version | Role |
|---------|---------|------|
| `inotify_simple` | 2.0.1 | The watcher's only runtime dependency (kernel `inotify` binding). |

### Testing dependencies (pinned in `requirements.txt`)

| Package | Version | Required? | Role |
|---------|---------|-----------|------|
| `pytest` | 9.2.0 | Required for the test suite | Test runner. |
| `pypdf` | 5.9.0 | Optional | Enables the strict PDF-validity test for generated decoys. |
| `python-docx` | 1.2.0 | Optional | Enables the strict DOCX-validity test. |
| `openpyxl` | 3.1.5 | Optional | Enables the strict XLSX-validity test. |
| LibreOffice | (apt package) | Optional | Enables the strongest "opens in a real application" tests. Installed via `apt`, not `pip`. |

Without the optional validators, the corresponding tests **skip cleanly** — they are not
counted as failures.

---

## 6. Installation Instructions

The following commands are reproduced from the verified Ubuntu guides
(`UBUNTU_DEMO_GUIDE.md`, `GENERATOR_UBUNTU_GUIDE.md`).

**Step 1 — Open the module folder.** From the directory that contains the `ai-rdr-m3/`
package:

```bash
cd ai-rdr-m3
ls
```

You should see `m3_checkpoint3.py`, `decoy_generator.py`, `generate_and_watch.py`,
`decoy_registry.py`, `tests/`, and so on.

**Step 2 — Confirm Python is available:**

```bash
python3 --version
```

If `python3` is not installed:

```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip
```

**Step 3 — Create and activate a virtual environment:**

```bash
python3 -m venv venv
source venv/bin/activate
```

Your prompt now begins with `(venv)`. To leave the environment later, run `deactivate`.

**Step 4 — Install the dependencies:**

```bash
pip install -r requirements.txt
```

**Step 5 (optional) — Install LibreOffice** for the strongest format-validity tests:

```bash
sudo apt update && sudo apt install -y libreoffice
```

---

## 7. Configuration Parameters

M3 has **no external configuration file**. Parameters are defined as module-level
constants (editable in source) and as constructor/CLI arguments. The verified values are:

**`m3_checkpoint3.py` constants:**

| Parameter | Default | Meaning |
|-----------|---------|---------|
| `COOLDOWN_SECONDS` | `5` | Operation-aware cooldown window (seconds), keyed on `(decoy_id, operation)`. |
| `MOVE_MATCH_WINDOW` | `1.0` | Seconds to wait for a `MOVED_TO` to pair with a buffered `MOVED_FROM` before concluding `MOVE_OUT`. |
| `WATCH_MASK` | `ACCESS \| OPEN \| MODIFY \| CLOSE_WRITE \| MOVED_FROM \| MOVED_TO \| CREATE \| DELETE \| DELETE_SELF \| ATTRIB` | The inotify events the watcher subscribes to. |
| `BASE` | `./test_lab` | Root of the watcher's disposable demo tree. |
| `DECOY_DIR` | `./test_lab/documents` | Directory holding the placeholder decoys. |
| `REGISTRY_FILE` | `./test_lab/registry.json` | Persisted registry for the watcher demo. |
| `PLACEHOLDER_DECOYS` | `report.txt`, `budget.txt`, `notes.txt` | Default decoys created by the watcher demo. |
| `CONTROL_FILE` | `real_user_file.txt` | Non-decoy control file used to demonstrate specificity. |

**`HoneyfileWatcher(...)` constructor arguments:**

| Argument | Default | Meaning |
|----------|---------|---------|
| `reg` | — | The `DecoyRegistry` to monitor (required). |
| `registry_file` | `REGISTRY_FILE` | Path the registry is persisted to on lifecycle changes. |
| `cooldown` | `COOLDOWN_SECONDS` | Override the cooldown window. |
| `move_match_window` | `MOVE_MATCH_WINDOW` | Override the move-pairing window. |
| `on_alert` | `None` | Optional `Callable[[Alert], None]` invoked for every alert (integration seam). |
| `verbose` | `False` | When `True`, prints a per-event trace in addition to alert blocks. |

**`generate_and_watch.py` command-line arguments:**

| Argument | Default | Meaning |
|----------|---------|---------|
| `folder` (positional) | `./demo_lab/documents` | Directory to plant decoys in. |
| `--count` | `5` | Number of decoys to generate. |
| `--seed` | `None` | Random seed for reproducible decoy names. |

**`test_inotify_overflow_stress.py` command-line arguments:**

| Argument | Default | Meaning |
|----------|---------|---------|
| `--events` | `None` (auto) | Number of synthetic events to generate. |
| `--timeout` | `5` | Seconds to wait for the overflow condition. |
| `--simulate` | off | Also run a clearly-labelled simulated overflow check (not counted as the real result). |

---

## 8. Running the Adaptive Honeyfile Generator

`generate_and_watch.py` ties the pieces together: it creates a few sample "real" files
(only if the target folder is empty) so the generator has something to match, generates
metadata-matched decoys, **saves the registry**, and then starts the watcher on exactly
those decoys. When run with no folder argument it uses a disposable `demo_lab/` folder as
its **default** target; any directory can be supplied instead as the positional `folder`
argument.

**In Terminal 1**, from the module folder with the virtual environment active:

```bash
python3 generate_and_watch.py --count 5
```

Useful variations:

```bash
python3 generate_and_watch.py --count 8 --seed 42      # reproducible names, 8 decoys
python3 generate_and_watch.py /path/to/your/folder     # target your own folder, not demo_lab
```

To use the generator programmatically:

```python
from decoy_registry import DecoyRegistry
from decoy_generator import generate_decoys

reg = DecoyRegistry()
generate_decoys(
    "/path/to/folder", 5, reg,
    registry_file="registry.json",          # persist the registry before watching
    report_path="generation_report.json",   # optional size/floor report
)
```

---

## 9. Running the Honeyfile Monitoring Service

The Checkpoint 3 watcher can be run directly on its own placeholder decoys (no generator
required). It creates a disposable `test_lab/` folder, registers three decoys, and watches
them.

**In Terminal 1**, from the module folder with the virtual environment active:

```bash
python3 m3_checkpoint3.py
```

Leave this terminal running — alerts appear here. Stop the watcher with `Ctrl+C`; it exits
cleanly and prints `Watches closed cleanly. Checkpoint 3 complete.`

To start fresh (new decoys, empty registry):

```bash
rm -rf test_lab
python3 m3_checkpoint3.py
```

---

## 10. Practical Usage Examples

Run the trigger commands in **Terminal 2** (from the module folder) and watch **Terminal 1**
for the alert. These commands are reproduced from `UBUNTU_DEMO_GUIDE.md`.

```bash
# READ  → READ alert (decoy d1)           [M3-UT-005]
cat test_lab/documents/report.txt

# WRITE → WRITE alert (decoy d2)          [M3-UT-006]
echo "extra line" >> test_lab/documents/budget.txt

# Normal file → NO alert (specificity)    [M3-UT-007]
cat test_lab/documents/real_user_file.txt

# De-duplication: three fast reads → ONE READ alert   [M3-UT-008]
# Wait out the 5-second cooldown from the earlier READ first, so the first
# of the three reads is the one that alerts.
sleep 6
cat test_lab/documents/report.txt
cat test_lab/documents/report.txt
cat test_lab/documents/report.txt

# DELETE → DELETE alert (decoy d3)        [M3-UT-012]
rm test_lab/documents/notes.txt

# RENAME → RENAME alert, identity preserved (stays d1)  [M3-UT-013]
mv test_lab/documents/report.txt test_lab/documents/report_v2.txt

# MOVE_OUT → alert with "unobservable" destination (decoy d2)  [M3-UT-014]
# After this, d2 leaves the watched tree: M3 cannot see or track it at /tmp.
mv test_lab/documents/budget.txt /tmp/budget.txt

# Wait for the 1-second move-matching window to expire so the MOVE_OUT is
# concluded before the decoy is moved back in.
sleep 2

# MOVE_IN → alert after moving the decoy back in
mv /tmp/budget.txt test_lab/documents/budget.txt
```

> After a rename or an in-tree move, interact with the decoy's **new** path — the watcher
> follows the decoy and keeps the same Decoy ID. A decoy moved **out** of a monitored
> directory is deactivated and is **no longer tracked**: M3 cannot observe interactions with
> it at its new, unknown location until it is moved back into a watched directory.

To confirm the generated decoys are structurally valid files (from
`GENERATOR_UBUNTU_GUIDE.md`, after running the generator):

```bash
file demo_lab/documents/*.pdf demo_lab/documents/*.xlsx
# Expected: "PDF document, version 1.4, 1 page(s)" and "Microsoft Excel 2007+"
cat demo_lab/generation_report.json
```

---

## 11. Automated Testing Instructions

With the virtual environment active and the watcher **stopped** (or in a separate terminal),
run the full suite:

```bash
python3 -m pytest tests/ -v
```

The suite drives the **real** watcher thread with genuine filesystem operations — `inotify`
is never mocked. The generator tests additionally open the generated `.pdf`/`.docx`/`.xlsx`
files with `pypdf`, `python-docx`, `openpyxl` and (if installed) LibreOffice; those
validator tests **skip** cleanly when a validator is absent.

**Optional, separate** overflow stress test (not part of `pytest tests/`):

```bash
python3 test_inotify_overflow_stress.py
python3 test_inotify_overflow_stress.py --simulate       # also run the simulated handler check
python3 test_inotify_overflow_stress.py --events 40000 --timeout 10
```

### Verified results (development environment, 8 November 2026)

Recorded in `TEST_EXECUTION_REPORT.md`. These are the development-environment results and
are reported as such; they are distinct from any individual assessor's own run.

| Suite | Result |
|-------|--------|
| `pytest tests/` (full suite) | **46 passed** on each of 3 runs (10 CP2 regression + 12 CP3 features + 24 generator, including 3 LibreOffice open tests) |
| Checkpoint 3 package only (watcher + registry, no generator) | **22 passed** |
| `test_inotify_overflow_stress.py` | **PASS** — a real kernel `IN_Q_OVERFLOW` was observed and recovery verified |

> The 22-test and 46-test runs are **separate scopes** and are not combined into a single
> figure. A `RESULT: NOT VERIFIED` from the overflow test means the local kernel queue did
> not overflow within the safe event cap — an environment limit, not a defect.

---

## 12. Expected Outputs and Alert Formats

### Watcher start-up (`m3_checkpoint3.py`)

```
============================================================
AI-RDR M3 | Checkpoint 3 - Honeyfile detection
============================================================

Registry file: .../test_lab/registry.json

Registered decoys (3):
  [d1] .../test_lab/documents/report.txt
  [d2] .../test_lab/documents/budget.txt
  [d3] .../test_lab/documents/notes.txt

Watched directories (1):
  wd=1  dir=.../test_lab/documents
  Decoys here: report.txt, budget.txt, notes.txt

Watcher is running. Press Ctrl+C to stop.
```

### Alert block

Every alert is printed in the following format (fields come from the `Alert` dataclass):

```
!!! HONEYFILE ALERT !!! Time: 2026-11-08 16:49:15
File: .../test_lab/documents/report.txt
Decoy ID: d1
Operation: READ
Event: [<flags.ACCESS: 1>]
```

Operation-specific fields:

| Operation | Representative `Event` flag | Extra `details` lines |
|-----------|-----------------------------|-----------------------|
| `READ` | `[<flags.ACCESS: 1>]` | — |
| `WRITE` | `[<flags.CLOSE_WRITE: 8>]` | — |
| `DELETE` | `[<flags.DELETE: 512>]` | — |
| `RENAME` | `[<flags.MOVED_TO: 128>]` | `from: <old path>` / `to: <new path>` |
| `MOVE_OUT` | `[<flags.MOVED_FROM: 64>]` | `destination: unobservable (left monitored tree)` |
| `MOVE_IN` | `[<flags.MOVED_TO: 128>]` | `source: unobservable` |

### In-process `Alert` object (for integration)

When an `on_alert` callback is supplied, each alert is also delivered as an `Alert`
dataclass instance with these fields:

| Field | Type | Description |
|-------|------|-------------|
| `decoy_id` | `str` | Stable decoy identifier (e.g. `d1`). |
| `path` | `str` | Absolute path of the touched decoy. |
| `operation` | `str` | One of `READ`, `WRITE`, `DELETE`, `RENAME`, `MOVE_OUT`, `MOVE_IN`. |
| `event_flags` | `list` | The raw inotify flags that produced the alert. |
| `time` | `str` | Local wall-clock timestamp (display only). |
| `details` | `dict` | Operation-specific context (e.g. `from`/`to`, `destination`). |

### Persisted registry (`registry.json`)

```json
{
  "version": 1,
  "decoys": [
    {
      "decoy_id": "d1",
      "path": "/.../test_lab/documents/report.txt",
      "watch_dir": "/.../test_lab/documents",
      "active": true,
      "registered_at": "2026-11-08T16:49:00+00:00"
    }
  ]
}
```

On lifecycle events, Checkpoint 3 may additionally set the optional keys
`deactivated_at`, `deactivated_reason`, `previous_paths` (list) and `moved_at`. The
`registered_at` value is local bookkeeping only — it is **not** an external alert
timestamp.

### Generation report (`generation_report.json`)

```json
{
  "real_size_range": [529, 2429],
  "decoys": [
    {
      "name": "budget_report.xlsx",
      "extension": ".xlsx",
      "target_size": 1800,
      "actual_size": 2256,
      "format_min_size": 2256,
      "size_floored": false
    }
  ]
}
```

In this example the `.xlsx` target (1800) falls below the format's structural minimum
(2256 bytes), so the decoy is written at that minimum; `size_floored` is `false` because
the result (2256) does not exceed the real-file range maximum (2429).

---

## 13. Integration with the AI-RDR Platform

M3 is used in two distinct ways. **This package is the standalone module.** The integrated
deployment is a separate configuration whose integrated-system wiring (for example the ARM
client and the Falco rule) lives in the platform repository, not in this package.

| Aspect | Standalone module (this package) | Integrated deployment |
|--------|----------------------------------|-----------------------|
| Entry point | `m3_checkpoint3.py`, `generate_and_watch.py` | A platform watcher that reuses the same detection logic |
| Alert destination | Console output and in-process `Alert` objects | Direct HTTP POST to the Automated Response Module (ARM) |
| Process attribution | None (inotify has no PID) | A real process ID/name correlated from Falco's own eBPF process-attribution fields |
| Response | None (M3 takes no action) | Handled by ARM (playbook selection; containment) |

### In-source integration seam

The real, in-source integration point is the `on_alert` callback on `HoneyfileWatcher`.
The snippet below is an **illustrative integration skeleton** showing where an alert would
be handed off — it is **not** a functioning ARM client (the body is a stub, and the actual
ARM client lives in the platform repository, not in this package):

```python
from decoy_registry import DecoyRegistry
from m3_checkpoint3 import HoneyfileWatcher, build_test_files, build_registry

def forward(alert):
    # ILLUSTRATIVE STUB — not a working ARM client.
    # A real integration would serialise alert.decoy_id / alert.path / alert.operation
    # and POST it to the integrated response path (ARM).
    ...

build_test_files()
reg = build_registry()
watcher = HoneyfileWatcher(reg, on_alert=forward, verbose=True)
watcher.run()
```

### Verified integrated behaviour (2 December 2026 integration test)

In the integrated deployment, M3's inotify watcher posts honeyfile touches **directly** to
ARM and correlates each touch to a real process ID against Falco's own eBPF process
attribution. In the live integration test, this path achieved **21/21 (100%) honeyfile
touch-to-process correlations** after a correlation fix.

The following distinctions are important and are preserved throughout the project
documentation:

- **Correlation is not containment.** 21/21 is a count of honeyfile touches correctly
  correlated to their triggering process. It is **not** a detection-accuracy figure, **not**
  a false-positive rate, and **not** a measure of containment.
- **M3 attribution is single-source.** When M3 contributes the PID, ARM records a
  single-source `possible_link`. A two-signal confirmation additionally requires an
  independent machine-learning signal to name the same process.

### M3 is not the fast local containment mechanism

> **Attribution boundary.** AI-RDR also contains a separate **fast local watcher** that
> trips on behavioural signatures and freezes a malicious process in a quarantine control
> group. In the live LockBit test (Run 11, 3 December 2026) that fast local watcher — **not
> M3** — performed the real-time containment. **M3's role is honeyfile detection and process
> attribution only; it does not perform process containment, and the fast local watcher's
> containment performance must not be attributed to M3.**

---

## 14. Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `ModuleNotFoundError: No module named 'inotify_simple'` | Dependencies not installed, or the virtual environment is not active | `source venv/bin/activate` then `pip install -r requirements.txt` |
| `python3: command not found` | Python not installed | `sudo apt install python3 python3-venv python3-pip` |
| `pip: command not found` | pip missing | `sudo apt install python3-pip`, or use `python3 -m pip ...` |
| A few tests report `SKIPPED` | Optional validators (`pypdf`/`python-docx`/`openpyxl`) or LibreOffice not installed | Normal, not a failure; install them to run those tests |
| No alert when you `cat` a decoy | Command run in the wrong folder, or the watcher is not running | Ensure Terminal 1 shows "Watcher is running", and run the command from the module folder so `test_lab/documents/...` resolves |
| Alerts stop after renaming/moving a decoy | Expected — the decoy has a new path | Interact with the **new** filename/path |
| `test_inotify_overflow_stress.py` prints `NOT VERIFIED` | The local kernel queue did not overflow within the safe event cap | Acceptable environment limit, not a defect; try `--events 60000` to push harder |
| `OSError: inotify instance limit reached` | Too many leftover inotify instances | Close extra watcher processes, or log out and back in |

---

## 15. Known Limitations

These are inherent limitations of the approach, disclosed by design — not defects:

- **No process attribution.** `inotify` reports *what* happened, never *which process* did
  it (no PID). Naming a process requires correlation with M1's audit telemetry in the
  integrated deployment.
- **Watches are not recursive**, and a move **out** of the watched tree cannot reveal its
  destination. M3 reports `MOVE_OUT` with an honest `"unobservable"` destination rather than
  guessing, and the decoy cannot be tracked at its unknown destination once it leaves a
  monitored directory.
- **Queue overflow is possible** under extreme activity (`IN_Q_OVERFLOW`). M3 detects it,
  warns (degraded state) and re-synchronises watches, but events lost during the overflow
  window are **not** recovered.
- **Decoy realism is metadata/structural, not semantic.** Generated `.pdf`/`.docx`/`.xlsx`
  files are structurally valid and openable, but their content is synthetic filler. The
  distinguishability evaluation is a separate candidate task and is **not** implemented here.
- **Size matching is approximate for structured formats.** A valid minimal `.xlsx`/`.docx`/
  `.pdf` has a structural floor; when that floor exceeds the real-file size range, the decoy
  is written at the minimum and the `size_floored` flag records it.
- **`WRITE` detection relies on close-after-write** (`IN_CLOSE_WRITE`); a long-lived open
  descriptor or a memory-mapped modification may be observed late or not at all.
- **The standalone module performs no process attribution, containment, or M5/M6 wiring.**
  Those belong to the integrated deployment ([Section 13](#13-integration-with-the-ai-rdr-platform)).

---

## 16. Module Author and Contribution

**Author:** Habiba Elfiky — Module 3 (Deception and Honeyfile Detection), CSIT321 Team 6,
University of Wollongong in Dubai.

**Individual contribution.** The M3 standalone module is this author's individual
engineering contribution: the metadata-matched decoy generator (directory profiling,
tokenised name synthesis, extension/size/timestamp matching, and valid PDF/DOCX/XLSX
generation); the `DecoyRegistry` (symlink-resolved exact-path identity, atomic persistence,
duplicate prevention, and the Checkpoint 3 lifecycle methods `deactivate` / `update_path` /
`reactivate_moved_in`); the `HoneyfileWatcher` (operation classification for
READ/WRITE/DELETE/RENAME/MOVE, operation-aware de-duplication, cookie-correlated move
handling, queue-overflow recovery and clean shutdown); the demonstration runner; and the
automated test suite plus the overflow stress test.

Wiring the honeyfile signal into the integrated Falco → ARM path is collaborative work that
touches other modules and is attributed jointly. The separate fast local containment
mechanism is **not** part of M3 and is not attributed to this author.

