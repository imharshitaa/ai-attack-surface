from engines.vulnerability.triage import compute_priority


class _FakeAsset:
    def __init__(self, public_exposure=False, gpu_enabled=False, risk_level="Low"):
        self.public_exposure = public_exposure
        self.gpu_enabled = gpu_enabled
        self.risk_level = risk_level


def test_severity_sets_the_base_score_with_no_asset():
    score, reasons = compute_priority("Critical")
    assert score == 9.0
    assert any("Base score for Critical severity" in r for r in reasons)
    assert any("No linked asset" in r for r in reasons)


def test_unknown_severity_falls_back_to_a_default_base():
    score, _reasons = compute_priority("Informational")
    assert score == 4.0


def test_exploitability_hint_from_category_is_explainable():
    score, reasons = compute_priority("High", category="SQL Injection")
    assert score == 8.5  # 7.0 base + 1.5 injection bonus
    assert any("Injection-class weakness" in r for r in reasons)


def test_exploitability_hint_from_cwe_id():
    score, reasons = compute_priority("Medium", cwe_id="CWE-89")
    assert score == 6.0  # 4.5 base + 1.5
    assert any("SQL injection (CWE-89)" in r for r in reasons)


def test_multiple_hints_stack_additively():
    score, reasons = compute_priority("High", category="injection", description="hardcoded secret present")
    assert score == 7.0 + 1.5 + 1.0
    assert len(reasons) >= 3


def test_linked_public_asset_adds_exposure_bonus_and_reason():
    asset = _FakeAsset(public_exposure=True)
    score, reasons = compute_priority("High", asset=asset)
    assert score == 8.5  # 7.0 + 1.5
    assert any("publicly exposed" in r for r in reasons)
    assert not any("No linked asset" in r for r in reasons)


def test_linked_asset_bonuses_all_stack():
    asset = _FakeAsset(public_exposure=True, gpu_enabled=True, risk_level="Critical")
    score, reasons = compute_priority("High", asset=asset)
    assert score == 7.0 + 1.5 + 0.5 + 0.5
    assert any("GPU-enabled" in r for r in reasons)
    assert any("already rated Critical risk" in r for r in reasons)


def test_score_is_capped_at_ten():
    asset = _FakeAsset(public_exposure=True, gpu_enabled=True, risk_level="Critical")
    score, _reasons = compute_priority("Critical", category="injection", cwe_id="CWE-89", asset=asset)
    assert score == 10.0


def test_final_score_reason_reports_severity_bucket():
    _score, reasons = compute_priority("Low")
    assert "Final priority score:" in reasons[-1]
