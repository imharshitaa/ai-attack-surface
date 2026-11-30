from engines.risk.scoring import (
    compute_asset_risk_score,
    heuristic_anomaly_flags,
    severity_for_score,
)


def test_base_score_passthrough():
    assert compute_asset_risk_score(5.0) == 5.0


def test_modifiers_stack_and_are_explainable():
    score = compute_asset_risk_score(5.0, public_exposure=True, gpu_enabled=True, unauthenticated=True)
    assert score == 9.0  # 5 + 2 + 1 + 1


def test_score_is_capped_at_ten():
    score = compute_asset_risk_score(9.0, public_exposure=True, gpu_enabled=True, unauthenticated=True)
    assert score == 10.0


def test_severity_bucket_thresholds():
    assert severity_for_score(9.0) == "Critical"
    assert severity_for_score(7.0) == "High"
    assert severity_for_score(4.0) == "Medium"
    assert severity_for_score(3.9) == "Low"
    assert severity_for_score(0.0) == "Low"


def test_anomaly_heuristic_flags_high_outlier():
    scores_by_type = {"TorchServe": [2.0, 2.1, 2.0, 9.5]}
    flags = heuristic_anomaly_flags(scores_by_type)
    assert flags["TorchServe"] is True


def test_anomaly_heuristic_requires_minimum_sample_size():
    scores_by_type = {"Jupyter": [9.0, 9.0]}
    flags = heuristic_anomaly_flags(scores_by_type)
    assert flags["Jupyter"] is False


def test_anomaly_heuristic_no_flag_for_uniform_scores():
    scores_by_type = {"RayServe": [5.0, 5.0, 5.0, 5.0]}
    flags = heuristic_anomaly_flags(scores_by_type)
    assert flags["RayServe"] is False
