# AI-RDR Backend

Deployable backend for the AI-RDR capstone project: ARM (Automated Response Module),
IRDP (Intelligent Ransomware Data Pipeline), PathPredict, and live ML inference — plus
the shared `pipeline/` feature-engineering package and the trained `v3` model artifacts
these all depend on.

**This is the shared source of truth between the diploma dev environment (`workstation`)
and live deployments (`airdr-detect`, via the devops agent).** Both sides clone/pull
this repo directly and push their changes back here — code should never again exist
only as a one-off tarball or as a manual patch applied straight to a live host.

## Layout

- `backend/` — the Flask app (`app.py`), ARM (`arm.py`, `actions.py`,
  `playbooks.py`, `host_controller.py`), IRDP (`irdp/`), PathPredict
  (`pathpredict.py`), live ML inference (`ml_scoring.py`), and tests (`tests/`).
- `pipeline/` — the feature-engineering/training package the offline ML pipeline and
  `backend/ml_scoring.py` both depend on (imported, never duplicated).
- `models/registry/v3/` — the trained ensemble artifacts (`rf_model.joblib`,
  `xgb_model.joblib`, `ensemble_config.json`, `metadata.json`).

## Setup

```
python3 -m venv .venv
.venv/bin/pip install -r backend/requirements.txt
.venv/bin/pytest backend/tests/
```

**Known hardware constraint on `airdr-detect`**: its CPU has no AVX/AVX2 support.
`backend/requirements.txt` pins `polars-lts-cpu` (not plain `polars`) for exactly this
reason — installing plain `polars` there will crash on import with `SIGILL`. Don't
change that pin without re-verifying on the real host.

**Known Python-version gap**: this repo is developed against Python 3.14, but the
real deployment target (`airdr-detect`) runs Python 3.10.12. `requirements.txt`'s
version ranges are set to cover both. If you hit a `datetime`/typing/syntax difference
between the two, that's why — check behavior on 3.10 before assuming 3.14's behavior
is universal (see `backend/irdp/normalize.py`'s and `backend/ml_scoring.py`'s
`_parse_ts` docstrings for a real example that already bit this project once).

## Related docs

The full design specs, deployment trackers, and decision history for every component
here live in the separate `diploma` project repo (`planning/*.md`) — this repo is just
the code.
