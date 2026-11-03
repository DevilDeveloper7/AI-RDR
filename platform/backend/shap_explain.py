"""
SHAP explanation for the real RF+XGBoost ensemble (task B1.5,
planning/shap-explainability-spec.md) - closes "the single largest gap of
all 8 screens" per dashboard-vs-backend-gap.md: no attribution
computation existed anywhere in this codebase before this.

**Open Decision #3, resolved** (combining two `TreeExplainer`s into one
ensemble attribution): weight each model's own per-feature SHAP values by
that model's ensemble weight before combining elementwise -
mathematically exact, not a heuristic, since SHAP values are linear in a
model's own output and `ensemble_proba` is itself a linear combination of
the two models' probability outputs (spec §2's full algebraic argument;
verified numerically in test_shap_explain.py's efficiency-property test,
not just asserted).

**One real deviation from the spec's own illustration, found empirically
while implementing this** (not assumed from the spec's text - the spec
itself says it wrote no implementation code): the spec suggested "both
explainers use the model's own default TreeExplainer behavior with no
background dataset" as the simplest option. Tested directly - it does
NOT actually work:
  - sklearn `RandomForestClassifier`'s default `TreeExplainer`
    (`feature_perturbation="tree_path_dependent"`, no background) already
    outputs PROBABILITY-space SHAP values for free (RF's per-leaf values
    already ARE class probabilities) - additivity against
    `predict_proba` holds exactly.
  - `XGBClassifier`'s default `TreeExplainer` outputs RAW MARGIN (logit)
    space instead - additivity against `predict_proba` does NOT hold
    (off by a nonlinear sigmoid transform, confirmed by computing both
    sides directly). Combining a probability-space RF attribution with a
    margin-space XGB attribution elementwise, as the spec's illustration
    implies, would silently be wrong - the two aren't on the same scale.
  - Fix: BOTH explainers use `feature_perturbation="interventional"` +
    `model_output="probability"` against the SAME real background sample
    (`models/registry/{MODEL_VERSION}/shap_background.joblib` - 98 real
    rows pooled from this project's own offline training sources, never
    fabricated). This puts both models in probability space, which is
    what the efficiency-property argument actually requires - verified:
    `combined_shap.sum() + combined_base_value` matches `ensemble_proba()`
    to float precision for a real test row.

**Lazy, not precomputed at detection time** (one more disclosed
deviation from the spec's §6 recommendation): computed on
`GET /api/alerts/<id>/explanation` from the already-persisted
`trigger.ml_detection` feature vector (confirmed present on every
ML-sourced trigger already), not inside `score_windows()`. The spec's
own stated reason for precomputing was avoiding rebuilding the EXPENSIVE
`TreeExplainer` per request, not the cheap per-row SHAP call itself -
this module still only builds each explainer ONCE per process
(`@lru_cache`), so that concern is still addressed. Doing it lazily
instead avoids touching the live, already-working `score_windows()` hot
path for every detection, most of which an analyst never opens - the
cost is only the first "view explanation" request per process lifetime
being slower.

**A third real deviation, found live on a real deploy, 2026-10-28**: the
exact `shap` version pinned here is 0.49.1, not a newer, "cleaner"
version - `airdr-detect`'s Python 3.10 has no installable wheel beyond
that (0.51+, where shap's own code correctly parses the base_score
format below, ships only `cp312-abi3` wheels - confirmed via pip's own
"no matching distribution" error, not assumed). 0.49.1's own
`XGBTreeModelLoader` can't parse how XGBoost 3.x serializes a
`XGBClassifier`'s `base_score` (a bracketed string, `"[5E-1]"`, not a
plain float) - this module's own `_patch_shap_xgboost_base_score()`
fixes that up at the one real source (shap's `decode_ubjson_buffer`
output) before shap's loader ever sees it, so this project isn't stuck
waiting on an upstream shap release this platform can't even install.
"""

from __future__ import annotations

import logging
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from backend.ml_scoring import MODEL_VERSION, REGISTRY_DIR, _load_models
from pipeline.features.event_categories import (
    ANOMALY_OTHER,
    AUTH,
    CRYPTO,
    FILE_ACCESS,
    FILE_DELETE,
    FILE_MODIFY,
    NETWORK,
    PROCESS_OTHER,
    PROCESS_SPAWN,
    REGISTRY,
    SERVICE,
    SYSCALL_GENERIC,
    THREAD,
)
from pipeline.training.dataset import FEATURE_COLUMNS, to_feature_matrix
from pipeline.training.model import DEFAULT_THRESHOLD, RF_WEIGHT, XGB_WEIGHT, ensemble_proba

log = logging.getLogger(__name__)

MODEL_NAME = f"rf_xgb_ensemble_{MODEL_VERSION}"

BACKGROUND_PATH = REGISTRY_DIR / "shap_background.joblib"

# Spec §3's display-name mapping - the Figma design's own 7 invented
# names don't match any real FEATURE_COLUMNS, so this maps the REAL
# columns to friendlier analyst-facing labels, never the other way.
FEATURE_LABELS: Dict[str, str] = {
    "n_events": "Event count",
    "file_mod_rate": "File modification rate",
    "write_read_ratio": "Write/read ratio",
    "rename_rate": "File rename rate",
    "unique_extensions_touched": "Unique file extensions touched",
    "event_mask": "Activity category mix",
    "entropy_score": "File content entropy",
    "encryption_rate": "Encryption-pattern rate",
    # v5 (2026-11-01, planning/model-methodology-review-progress.md)
    "new_extension_rate": "Never-seen-before extension rate",
    "distinct_paths_touched": "Distinct files touched",
}


def _patch_shap_xgboost_base_score() -> None:
    """Real platform bug, found live on airdr-detect, 2026-10-28 - not a
    hypothetical. shap is pinned to exactly 0.49.1 (see
    backend/requirements.txt's own long comment): it's the only version
    with a prebuilt wheel for airdr-detect's Python 3.10 (0.51+, where
    this bug is actually fixed upstream, ships only cp312-abi3 wheels -
    Python 3.12+ only), and 0.49.1's `XGBTreeModelLoader.__init__` does
    `float(learner_model_param["base_score"])` directly on shap's own
    `decode_ubjson_buffer()` output. XGBoost 3.x serializes `base_score`
    as a bracketed array-string (`"[5E-1]"`, for multi-output-model
    compatibility) instead of a plain float string - a bare `float()`
    call can't parse that, raising `ValueError: could not convert
    string to float: '[5E-1]'` for every real XGBClassifier in this
    project's registry.

    Patches shap's own `decode_ubjson_buffer` (the single choke point
    whose output feeds the buggy parse, confirmed by reading shap
    0.49.1's actual source, not guessed) to strip the brackets before
    `XGBTreeModelLoader` ever sees the value - fixing the one real bug
    at its one real source, rather than reaching for an upstream shap
    release this platform cannot install. Idempotent (checks a sentinel
    attribute) and a safe no-op against a non-bracketed base_score
    (string or already-numeric) - verified against the real registry
    model, not just the error case, in test_shap_explain.py."""
    import re

    from shap.explainers import _tree as shap_tree

    if getattr(shap_tree.decode_ubjson_buffer, "_airdr_base_score_patched", False):
        return

    original_decode = shap_tree.decode_ubjson_buffer

    def _patched_decode(fd: Any) -> Any:
        model = original_decode(fd)
        try:
            param = model["learner"]["learner_model_param"]
            raw = param.get("base_score")
            if isinstance(raw, str):
                match = re.fullmatch(r"\[(.+)\]", raw.strip())
                if match:
                    param["base_score"] = match.group(1)
        except (KeyError, TypeError):
            pass  # Not XGBoost's own shape (e.g. called for the RF explainer) - leave untouched.
        return model

    _patched_decode._airdr_base_score_patched = True  # type: ignore[attr-defined]
    shap_tree.decode_ubjson_buffer = _patched_decode


@lru_cache(maxsize=1)
def _load_explainers() -> Optional[Tuple[Any, Any]]:
    """Builds both TreeExplainers once per process, from the already-
    loaded rf/xgb model objects (ml_scoring._load_models() - zero extra
    I/O for the models themselves) plus the real background sample.
    Returns None if shap isn't installed or the background file is
    missing - callers must treat that as "explanation unavailable", not
    fabricate one."""
    try:
        import shap
    except ImportError:
        log.warning("shap is not installed - SHAP explanations unavailable")
        return None

    _patch_shap_xgboost_base_score()

    if not BACKGROUND_PATH.exists():
        log.warning("SHAP background sample missing at %s - explanations unavailable", BACKGROUND_PATH)
        return None

    import joblib

    rf, xgb = _load_models()
    background = joblib.load(BACKGROUND_PATH)

    explainer_rf = shap.TreeExplainer(
        rf, data=background, model_output="probability", feature_perturbation="interventional"
    )
    explainer_xgb = shap.TreeExplainer(
        xgb, data=background, model_output="probability", feature_perturbation="interventional"
    )
    return explainer_rf, explainer_xgb


def _class1_values_and_base(explanation: Any) -> Tuple[np.ndarray, float]:
    """Both explainers are configured identically (model_output=
    "probability", feature_perturbation="interventional") but still
    differ in one real, harmless way: RF's binary-classifier output
    keeps a 2-class dimension (values.shape == (1, 8, 2)), XGBoost's
    collapses to a single column (values.shape == (1, 8)) - confirmed
    empirically, not assumed. Slices to the ransomware (class 1) column
    when present, matching Pavel's m2_pipeline._explain()'s own identical
    check."""
    values = np.asarray(explanation.values)
    base_values = np.asarray(explanation.base_values)
    if values.ndim == 3:
        return values[0, :, 1], float(base_values[0, 1])
    return values[0], float(base_values[0])


def explain(ml_detection: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Real attribution for one ML-sourced trigger's own
    `ml_detection` dict (the exact `ai-rdr-ml-detections-*`-shaped dict
    already stored on `trigger.ml_detection` - backend/ml_scoring.py's
    `score_windows()` output). Returns None - never a fabricated
    explanation - when `ml_detection` is absent (a non-ML-sourced
    trigger, e.g. a pure honey-file access) or explainers couldn't be
    built (shap missing / background missing)."""
    if not ml_detection:
        return None

    explainers = _load_explainers()
    if explainers is None:
        return None
    explainer_rf, explainer_xgb = explainers

    row = {col: ml_detection.get(col) for col in FEATURE_COLUMNS}
    X = to_feature_matrix(pd.DataFrame([row]))

    rf, xgb = _load_models()
    probability = float(ensemble_proba(rf, xgb, X)[0])

    rf_values, rf_base = _class1_values_and_base(explainer_rf(X))
    xgb_values, xgb_base = _class1_values_and_base(explainer_xgb(X))

    combined_shap = RF_WEIGHT * rf_values + XGB_WEIGHT * xgb_values
    combined_base = RF_WEIGHT * rf_base + XGB_WEIGHT * xgb_base

    contributions: List[Dict[str, Any]] = []
    for index, feature in enumerate(FEATURE_COLUMNS):
        raw_value = row[feature]
        shap_value = float(combined_shap[index])
        contributions.append(
            {
                "feature": feature,
                "label": FEATURE_LABELS[feature],
                # NaN isn't valid JSON - a genuinely missing feature
                # value (e.g. no byte-level entropy capture live yet)
                # reports None, never a fabricated 0.0.
                "value": None if raw_value is None or (isinstance(raw_value, float) and np.isnan(raw_value)) else float(raw_value),
                "shap_value": shap_value,
                "direction": "toward_ransomware" if shap_value > 0 else "toward_benign",
            }
        )
    contributions.sort(key=lambda c: abs(c["shap_value"]), reverse=True)

    return {
        "model": MODEL_NAME,
        "ransomware_probability": probability,
        "threshold": DEFAULT_THRESHOLD,
        "base_value": float(combined_base),
        "contributions": contributions,
        "explanation_line": explanation_line(contributions, probability),
    }


# event_mask is a bitmask (pipeline/features/event_categories.py), not a
# continuous measurement - f"{value:.2f}" on it produces nonsense like
# "2048.00" in explanation_line() below. Decodes it into the real
# category names instead - same vocabulary event_categories.py itself
# documents, friendlier labels than its own BIT_NAMES symbol strings
# (kept in sync with dashboard/src/pages/ResponsePage.tsx's own
# EVENT_MASK_BITS port - both derived from this one real source).
_EVENT_MASK_LABELS: Dict[int, str] = {
    FILE_ACCESS: "File access",
    FILE_MODIFY: "File modify",
    FILE_DELETE: "File delete",
    PROCESS_SPAWN: "Process spawn",
    PROCESS_OTHER: "Process (other)",
    NETWORK: "Network",
    REGISTRY: "Registry",
    CRYPTO: "Crypto operation",
    THREAD: "Thread control",
    SERVICE: "Service control",
    SYSCALL_GENERIC: "Syscall (generic)",
    AUTH: "Authentication",
    ANOMALY_OTHER: "Anomaly (other)",
}


def _describe_event_mask(mask: int) -> str:
    names = [label for bit, label in _EVENT_MASK_LABELS.items() if mask & bit]
    return ", ".join(names) if names else "none"


def explanation_line(contributions: List[Dict[str, Any]], ransomware_probability: float) -> str:
    """No LLM call - a flat template over the top-ranked real
    contributions, same convention as backend/risk_fusion.py's
    `fuse()`/`fusion_line` (spec §4). `contributions` is assumed already
    sorted by |shap_value| descending (explain()'s own contract)."""
    if not contributions:
        return f"No feature attribution available - ransomware likelihood {ransomware_probability:.0%}."

    def _fmt(c: Dict[str, Any]) -> str:
        if c["value"] is None:
            return "an unknown value"
        if c.get("feature") == "event_mask":
            return _describe_event_mask(int(c["value"]))
        return f"{c['value']:.2f}"

    primary = contributions[0]
    verb = "elevated" if primary["direction"] == "toward_ransomware" else "reduced"
    line = f"{primary['label']} was {verb} ({_fmt(primary)}), the strongest driver"
    if len(contributions) > 1:
        secondary = contributions[1]
        line += f", with {secondary['label']} ({_fmt(secondary)}) as a secondary factor"
    return f"{line} - ransomware likelihood {ransomware_probability:.0%}."
