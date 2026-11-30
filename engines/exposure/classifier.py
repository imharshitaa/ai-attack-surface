"""AI attack-surface exposure classification.

Reuses the working fingerprint/exposure logic from engines.discovery.legacy_scanner
rather than re-implementing it, and adds the confidence tier required by the
findings model: observed exposure vs. suspected weakness vs. confirmed vulnerability.
"""

from engines.discovery.legacy_scanner import (
    SERVICE_PROFILES,
    analyze_exposure,
    build_attack_path,
    detect_service_from_text,
    get_service_profile,
)

__all__ = [
    "SERVICE_PROFILES",
    "analyze_exposure",
    "build_attack_path",
    "detect_service_from_text",
    "get_service_profile",
    "classify_confidence",
]

UNAUTHENTICATED_CLASSIFICATIONS = {"AI Inference API", "LLM Runtime", "AI Runtime"}


def classify_confidence(service_classification: str, exposure_category: str, http_status: str = "") -> str:
    """Distinguish observed exposure from a suspected weakness.

    This platform does not perform exploitation, so nothing is ever auto-labeled
    'confirmed_vulnerability' from discovery alone — that tier is reserved for
    findings validated through the Red Team Lab or manual triage.
    """
    if exposure_category in {"Authentication Prompt Detected"}:
        return "observed_exposure"
    if service_classification in UNAUTHENTICATED_CLASSIFICATIONS or exposure_category in {
        "Unauthenticated AI Interface",
        "Exposed Notebook",
        "Vector Database Exposure",
    }:
        return "suspected_weakness"
    return "observed_exposure"
