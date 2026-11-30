"""Deterministic risk scoring shared by discovery, red-team, and correlation findings.

Scores are built from explicit, explainable rules (never a black box) so the
Copilot and UI can always say *why* something scored the way it did.
"""

import statistics

SEVERITY_BUCKETS = [
    (9, "Critical"),
    (7, "High"),
    (4, "Medium"),
    (0, "Low"),
]


def severity_for_score(score: float) -> str:
    for threshold, label in SEVERITY_BUCKETS:
        if score >= threshold:
            return label
    return "Low"


def compute_asset_risk_score(
    base_score: float,
    public_exposure: bool = False,
    gpu_enabled: bool = False,
    unauthenticated: bool = False,
) -> float:
    """Adjust a service-profile base score with explainable exposure modifiers."""
    score = base_score
    if public_exposure:
        score += 2
    if gpu_enabled:
        score += 1
    if unauthenticated:
        score += 1
    return min(round(score, 1), 10)


def explain_score(
    base_score: float,
    public_exposure: bool = False,
    gpu_enabled: bool = False,
    unauthenticated: bool = False,
) -> list[str]:
    reasons = [f"Base service risk score: {base_score}"]
    if public_exposure:
        reasons.append("+2 publicly exposed")
    if gpu_enabled:
        reasons.append("+1 GPU-enabled workload")
    if unauthenticated:
        reasons.append("+1 no authentication observed")
    return reasons


def heuristic_anomaly_flags(asset_scores_by_type: dict[str, list[float]]) -> dict[str, bool]:
    """Pure-python z-score heuristic: flag asset types whose score distribution has a
    high-side outlier (>1.5 standard deviations above the group mean). This is a
    lightweight statistical heuristic, not a trained ML model — labeled as such
    everywhere it surfaces in the UI.
    """
    flags: dict[str, bool] = {}
    for asset_type, scores in asset_scores_by_type.items():
        if len(scores) < 3:
            flags[asset_type] = False
            continue
        mean = statistics.mean(scores)
        stdev = statistics.pstdev(scores) or 1.0
        flags[asset_type] = max(scores) > mean + 1.5 * stdev
    return flags
