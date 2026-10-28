"""
SHAP explanation tests (task B1.5). Uses the REAL trained models and the
real background sample (models/registry/v4/*.joblib) - same convention
as test_ml_scoring.py's own "hand-scored against the real models"
tests, since the whole point here is a correctness identity (the
efficiency property) that only means something against the real
ensemble, not a fake.
"""

from __future__ import annotations

import math

import pytest

from backend.shap_explain import MODEL_NAME, _patch_shap_xgboost_base_score, explain, explanation_line
from backend.ml_scoring import MODEL_VERSION
from pipeline.training.model import DEFAULT_THRESHOLD

ML_DETECTION = {
    "model_version": "v4",
    "anomaly_score": 0.78,
    "n_events": 340,
    "file_mod_rate": 12.5,
    "write_read_ratio": 4.1,
    "rename_rate": 0.62,
    "unique_extensions_touched": 5,
    "event_mask": 7,
    "entropy_score": 0.87,
    "encryption_rate": 0.9,
}


def test_model_name_matches_the_real_registry_version():
    assert MODEL_NAME == f"rf_xgb_ensemble_{MODEL_VERSION}"


def test_none_or_empty_detection_returns_none_not_fabricated():
    assert explain(None) is None
    assert explain({}) is None


def test_efficiency_property_combined_shap_matches_ensemble_proba_exactly():
    """The real correctness test the spec calls for (§8): combined SHAP
    values + combined base value must equal ensemble_proba() to float
    precision, not approximately - this is an exact algebraic identity
    (SHAP values are linear in each model's own output, and
    ensemble_proba is itself a linear combination of the two models'
    probability outputs), not a heuristic."""
    result = explain(ML_DETECTION)
    assert result is not None

    total_shap = sum(c["shap_value"] for c in result["contributions"])
    assert total_shap + result["base_value"] == pytest.approx(result["ransomware_probability"], abs=1e-6)


def test_contributions_cover_every_real_feature_column_exactly_once():
    from pipeline.training.dataset import FEATURE_COLUMNS

    result = explain(ML_DETECTION)
    features = {c["feature"] for c in result["contributions"]}
    assert features == set(FEATURE_COLUMNS)
    assert len(result["contributions"]) == len(FEATURE_COLUMNS)


def test_contributions_sorted_by_absolute_shap_value_descending():
    result = explain(ML_DETECTION)
    magnitudes = [abs(c["shap_value"]) for c in result["contributions"]]
    assert magnitudes == sorted(magnitudes, reverse=True)


def test_direction_matches_the_sign_of_shap_value():
    result = explain(ML_DETECTION)
    for c in result["contributions"]:
        if c["shap_value"] > 0:
            assert c["direction"] == "toward_ransomware"
        else:
            assert c["direction"] == "toward_benign"


def test_missing_feature_values_report_value_none_not_a_fabricated_zero():
    detection = dict(ML_DETECTION)
    detection["entropy_score"] = None
    detection["encryption_rate"] = None
    result = explain(detection)
    assert result is not None
    by_feature = {c["feature"]: c for c in result["contributions"]}
    assert by_feature["entropy_score"]["value"] is None
    assert by_feature["encryption_rate"]["value"] is None
    # The SHAP value itself must still be a real, finite number - a
    # missing feature value degrades gracefully (native NaN handling),
    # it doesn't silently drop that feature from the attribution.
    assert math.isfinite(by_feature["entropy_score"]["shap_value"])


def test_threshold_matches_the_real_default():
    result = explain(ML_DETECTION)
    assert result["threshold"] == DEFAULT_THRESHOLD


def test_explanation_line_names_the_top_two_features():
    result = explain(ML_DETECTION)
    primary_label = result["contributions"][0]["label"]
    secondary_label = result["contributions"][1]["label"]
    assert primary_label in result["explanation_line"]
    assert secondary_label in result["explanation_line"]


def test_explanation_line_decodes_event_mask_instead_of_printing_a_raw_bitmask():
    """Real UX bug found live, 2026-10-28: event_mask is a bitmask, not a
    continuous measurement - the generic f"{value:.2f}" formatting was
    producing nonsense like "2048.00" in a human-facing sentence."""
    line = explanation_line(
        [{"label": "Activity category mix", "value": 2048, "direction": "toward_ransomware", "feature": "event_mask"}],
        ransomware_probability=0.76,
    )
    assert "Authentication" in line
    assert "2048.00" not in line
    assert "2048" not in line


def test_explanation_line_with_a_single_contribution_has_no_secondary_factor():
    line = explanation_line(
        [{"label": "File content entropy", "value": 0.9, "direction": "toward_ransomware"}],
        ransomware_probability=0.94,
    )
    assert "strongest driver" in line
    assert "secondary factor" not in line
    assert "94%" in line


def test_explanation_line_with_no_contributions_is_honest_not_fabricated():
    line = explanation_line([], ransomware_probability=0.5)
    assert "No feature attribution available" in line
    assert "50%" in line


def test_explanation_line_handles_a_none_value_without_crashing():
    line = explanation_line(
        [{"label": "File content entropy", "value": None, "direction": "toward_ransomware"}],
        ransomware_probability=0.7,
    )
    assert "an unknown value" in line


# ---------------------------------------------------------------------------
# _patch_shap_xgboost_base_score() - the real shap==0.49.1 compatibility
# fix (backend/requirements.txt's own long comment has the full story:
# airdr-detect's Python 3.10 has no installable shap wheel past 0.49.1,
# whose XGBTreeModelLoader can't parse XGBoost 3.x's bracketed
# base_score string). explain()'s own passing tests above already
# exercise this against the real model on whatever shap version is
# actually installed - these tests check the patch function's own
# behavior directly (bracket-stripping, idempotency, safety on
# already-plain input), independent of which shap version happens to
# be installed when this suite runs.
# ---------------------------------------------------------------------------


def _decode_with(monkeypatch, model: dict):
    import json

    from shap.explainers import _tree as shap_tree

    # Stands in for shap's real decode_ubjson_buffer (which reads an
    # actual ubjson byte stream) - this test is only about the patch's
    # own bracket-stripping logic on the decoded dict, not shap's own
    # ubjson parsing, so a plain JSON round-trip is enough.
    monkeypatch.setattr(shap_tree, "decode_ubjson_buffer", lambda fd: json.loads(fd))
    _patch_shap_xgboost_base_score()
    return shap_tree.decode_ubjson_buffer(json.dumps(model))


def test_patch_strips_brackets_from_a_real_bracketed_base_score(monkeypatch):
    model = {"learner": {"learner_model_param": {"base_score": "[5E-1]"}}}
    result = _decode_with(monkeypatch, model)
    assert result["learner"]["learner_model_param"]["base_score"] == "5E-1"
    assert float(result["learner"]["learner_model_param"]["base_score"]) == 0.5


def test_patch_is_a_safe_noop_on_an_already_plain_base_score(monkeypatch):
    model = {"learner": {"learner_model_param": {"base_score": "0.5"}}}
    result = _decode_with(monkeypatch, model)
    assert result["learner"]["learner_model_param"]["base_score"] == "0.5"


def test_patch_is_a_safe_noop_when_the_shape_is_missing_entirely(monkeypatch):
    """Called for the RF explainer too (not just XGB) - must not raise
    just because a non-XGBoost model shape doesn't have this field."""
    model = {"not": "an xgboost model at all"}
    result = _decode_with(monkeypatch, model)
    assert result == model


def test_patch_only_wraps_the_decoder_once():
    from shap.explainers import _tree as shap_tree

    _patch_shap_xgboost_base_score()
    wrapped_once = shap_tree.decode_ubjson_buffer
    _patch_shap_xgboost_base_score()
    assert shap_tree.decode_ubjson_buffer is wrapped_once
