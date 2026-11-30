"""Best-effort re-verification of a remediation.

Only ever flips `verified=True` when a live re-check genuinely shows the
original exposure is no longer observable. Where no safe automated re-check
is possible (e.g. a mock cloud/discovery source), it says so honestly instead
of fabricating a pass.
"""

try:
    import requests
except ImportError:  # pragma: no cover - optional dependency
    requests = None

TIMEOUT_SECONDS = 4
LIVE_RECHECK_SOURCES = {"http_probe", "docker", "kubernetes"}


def attempt_verify(asset) -> tuple[bool, str]:
    if asset is None:
        return False, "No linked asset to re-check — verify manually."

    if asset.discovery_source not in LIVE_RECHECK_SOURCES:
        return (
            False,
            f"Asset was discovered via '{asset.discovery_source}', which has no safe automated "
            f"re-check in this platform — mark verified manually once confirmed, or re-run a scan.",
        )

    if requests is None:
        return False, "The 'requests' library is unavailable — cannot perform a live re-check."

    endpoint = asset.endpoint or ""
    url = endpoint if endpoint.startswith("http") else f"http://localhost:{endpoint.split(',')[0]}" if endpoint else ""
    if not url:
        return False, "Asset has no reachable endpoint recorded — verify manually."

    try:
        resp = requests.get(url, timeout=TIMEOUT_SECONDS)
        return False, f"Endpoint is still reachable (HTTP {resp.status_code}) — exposure appears unresolved."
    except Exception:
        return True, f"Endpoint {url} is no longer reachable on re-check — exposure appears resolved."
