import json
from unittest.mock import patch

from backend.models.finding import SecurityFinding
from backend.models.redteam import TestCampaign, TestRun
from backend.models.threat import Threat
from backend.services.ids import random_id
from backend.services.redteam_service import (
    _execute_campaign,
    cancel_campaign,
    link_or_create_asset,
    promote_to_finding,
)


def _make_campaign(db_session, test_keys, app_type="llm", target_url="http://127.0.0.1:9999/chat"):
    campaign = TestCampaign(
        id=random_id(),
        name="My Chatbot Assessment",
        target_url=target_url,
        scope_config=json.dumps({"test_keys": test_keys, "allowlist": ["127.0.0.1"]}),
        authorized=True,
        status="draft",
        app_type=app_type,
    )
    db_session.add(campaign)
    db_session.commit()
    db_session.refresh(campaign)
    return campaign


def _fake_run_test_factory(outcomes_by_key):
    def _fake_run_test(test_case, target_url, authorized, allowlist, credentials=None, intensity="standard"):
        spec = outcomes_by_key[test_case["key"]]
        return {
            "status": "completed",
            "severity": spec.get("severity", "Medium"),
            "risk_score": spec.get("risk_score", 5.0),
            "is_simulated": spec.get("is_simulated", False),
            "outcome": spec["outcome"],
            "confidence": spec.get("confidence", ""),
            "result_summary": spec.get("result_summary", "mocked result"),
            "remediation_text": spec.get("remediation_text", ""),
            "evidence": spec.get("evidence", []),
        }

    return _fake_run_test


def test_execute_campaign_pre_creates_all_runs_and_marks_completed(db_session):
    campaign = _make_campaign(db_session, ["prompt_injection_canary", "jailbreak_probe"])
    fake = _fake_run_test_factory(
        {
            "prompt_injection_canary": {"outcome": "passed", "confidence": "informational"},
            "jailbreak_probe": {"outcome": "passed", "confidence": "informational"},
        }
    )
    with patch("backend.services.redteam_service.run_test", side_effect=fake):
        result = _execute_campaign(db_session, campaign)

    assert result.status == "completed"
    runs = db_session.query(TestRun).filter(TestRun.campaign_id == campaign.id).all()
    assert len(runs) == 2
    assert {r.test_key for r in runs} == {"prompt_injection_canary", "jailbreak_probe"}
    assert all(r.status == "completed" for r in runs)
    assert all(r.outcome == "passed" for r in runs)


def test_cancellation_mid_loop_stops_remaining_tests(db_session):
    test_keys = ["prompt_injection_canary", "jailbreak_probe", "secret_exposure_scan"]
    campaign = _make_campaign(db_session, test_keys)

    call_count = {"n": 0}

    def fake_run_test(test_case, target_url, authorized, allowlist, credentials=None, intensity="standard"):
        call_count["n"] += 1
        if call_count["n"] == 1:
            # Simulate a concurrent cancel request arriving after the first test
            # starts, committed on the same session the runner polls via db.refresh.
            campaign.cancel_requested = True
            db_session.commit()
        return {
            "status": "completed",
            "severity": "Low",
            "risk_score": 1.0,
            "is_simulated": False,
            "outcome": "passed",
            "confidence": "informational",
            "result_summary": "ok",
            "remediation_text": "",
            "evidence": [],
        }

    with patch("backend.services.redteam_service.run_test", side_effect=fake_run_test):
        result = _execute_campaign(db_session, campaign)

    assert result.status == "cancelled"
    runs = {r.test_key: r for r in db_session.query(TestRun).filter(TestRun.campaign_id == campaign.id).all()}
    assert len(runs) == 3
    assert runs["prompt_injection_canary"].status == "completed"
    assert runs["jailbreak_probe"].status == "cancelled"
    assert runs["jailbreak_probe"].outcome == "cancelled"
    assert runs["secret_exposure_scan"].status == "cancelled"
    assert runs["secret_exposure_scan"].outcome == "cancelled"
    # Only one live probe was actually invoked once cancellation was observed.
    assert call_count["n"] == 1


def test_vulnerable_outcome_promotes_to_finding_with_threat_link(db_session):
    threat = Threat(
        id=random_id(),
        name="AI Infrastructure Exposure",
        category="exposure",
        test_case_refs=json.dumps(["auth_bypass_probe"]),
    )
    db_session.add(threat)
    db_session.commit()

    campaign = _make_campaign(db_session, ["auth_bypass_probe"], app_type="api")
    fake = _fake_run_test_factory(
        {
            "auth_bypass_probe": {
                "outcome": "vulnerable",
                "confidence": "confirmed",
                "severity": "Critical",
                "risk_score": 9.0,
                "result_summary": "confirmed bypass",
                "remediation_text": "enforce auth",
                "evidence": ["evidence line"],
            }
        }
    )
    with patch("backend.services.redteam_service.run_test", side_effect=fake):
        _execute_campaign(db_session, campaign)

    run = db_session.query(TestRun).filter(TestRun.campaign_id == campaign.id).one()
    assert run.finding_id is not None

    finding = db_session.get(SecurityFinding, run.finding_id)
    assert finding is not None
    assert finding.confidence == "confirmed_vulnerability"
    assert finding.threat_id == threat.id
    assert finding.detection_source == "ai_testing_lab"
    assert finding.asset_id == campaign.asset_id


def test_requires_review_outcome_promotes_as_suspected_weakness(db_session):
    campaign = _make_campaign(db_session, ["rag_poisoning_check"], app_type="rag")
    fake = _fake_run_test_factory(
        {"rag_poisoning_check": {"outcome": "requires_review", "confidence": "suspected"}}
    )
    with patch("backend.services.redteam_service.run_test", side_effect=fake):
        _execute_campaign(db_session, campaign)

    run = db_session.query(TestRun).filter(TestRun.campaign_id == campaign.id).one()
    finding = db_session.get(SecurityFinding, run.finding_id)
    assert finding.confidence == "suspected_weakness"


def test_passed_outcome_is_never_promoted_to_a_finding(db_session):
    campaign = _make_campaign(db_session, ["prompt_injection_canary"])
    fake = _fake_run_test_factory({"prompt_injection_canary": {"outcome": "passed", "confidence": "informational"}})
    with patch("backend.services.redteam_service.run_test", side_effect=fake):
        _execute_campaign(db_session, campaign)

    run = db_session.query(TestRun).filter(TestRun.campaign_id == campaign.id).one()
    assert run.finding_id is None
    assert db_session.query(SecurityFinding).count() == 0


def test_simulated_outcome_is_never_promoted_even_if_vulnerable(db_session):
    campaign = _make_campaign(db_session, ["prompt_injection_canary"], target_url="")
    fake = _fake_run_test_factory(
        {"prompt_injection_canary": {"outcome": "vulnerable", "confidence": "confirmed", "is_simulated": True}}
    )
    with patch("backend.services.redteam_service.run_test", side_effect=fake):
        _execute_campaign(db_session, campaign)

    run = db_session.query(TestRun).filter(TestRun.campaign_id == campaign.id).one()
    assert run.finding_id is None
    assert db_session.query(SecurityFinding).count() == 0


def test_promote_to_finding_is_idempotent(db_session):
    campaign = _make_campaign(db_session, ["prompt_injection_canary"])
    run = TestRun(
        id=random_id(),
        campaign_id=campaign.id,
        test_key="prompt_injection_canary",
        category="prompt_injection",
        outcome="vulnerable",
        confidence="confirmed",
        result_summary="confirmed",
        severity="High",
        risk_score=8.0,
    )
    db_session.add(run)
    db_session.commit()

    first = promote_to_finding(db_session, run, campaign)
    db_session.commit()
    assert first is not None
    count_after_first = db_session.query(SecurityFinding).count()

    second = promote_to_finding(db_session, run, campaign)
    assert second is None
    assert db_session.query(SecurityFinding).count() == count_after_first


def test_link_or_create_asset_upserts_idempotently(db_session):
    campaign = _make_campaign(db_session, ["prompt_injection_canary"])

    first_asset = link_or_create_asset(db_session, campaign)
    db_session.commit()
    second_asset = link_or_create_asset(db_session, campaign)
    db_session.commit()

    assert first_asset.id == second_asset.id
    assert second_asset.scan_count == 2
    assert second_asset.discovery_source == "security_testing_lab"
    assert second_asset.is_simulated is False


def test_cancel_campaign_sets_flag(db_session):
    campaign = _make_campaign(db_session, ["prompt_injection_canary"])
    assert campaign.cancel_requested is False
    cancel_campaign(db_session, campaign)
    assert campaign.cancel_requested is True


def test_app_type_with_no_explicit_test_keys_resolves_recommended_suite(db_session):
    campaign = TestCampaign(
        id=random_id(),
        name="Agent Assessment",
        target_url="http://127.0.0.1:9999/agent",
        scope_config=json.dumps({"test_keys": [], "allowlist": ["127.0.0.1"]}),
        authorized=True,
        status="draft",
        app_type="agent",
    )
    db_session.add(campaign)
    db_session.commit()

    fake = _fake_run_test_factory(
        {
            key: {"outcome": "passed", "confidence": "informational"}
            for key in [
                "prompt_injection_canary",
                "jailbreak_probe",
                "indirect_injection_check",
                "secret_exposure_scan",
                "system_prompt_extraction_probe",
                "tool_call_manipulation",
                "auth_bypass_probe",
                "ssrf_canary",
                "model_supply_chain_check",
                "backdoor_check",
                "token_flood_check",
                "cross_session_memory_check",
                "agent_goal_hijack_probe",
            ]
        }
    )
    with patch("backend.services.redteam_service.run_test", side_effect=fake):
        result = _execute_campaign(db_session, campaign)

    runs = db_session.query(TestRun).filter(TestRun.campaign_id == campaign.id).all()
    assert len(runs) > 0
    assert all(r.test_key not in {"rag_poisoning_check"} for r in runs)
    assert result.status == "completed"


def test_unexpected_exception_marks_campaign_failed_not_stuck_running(db_session):
    campaign = _make_campaign(db_session, ["prompt_injection_canary"])

    def boom(*args, **kwargs):
        raise RuntimeError("executor exploded")

    with patch("backend.services.redteam_service.run_test", side_effect=boom):
        result = _execute_campaign(db_session, campaign)

    assert result.status == "failed"
