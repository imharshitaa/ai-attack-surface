from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.api import deps
from backend.main import app
from backend.models.redteam import TestCampaign
from backend.services import redteam_service


@pytest.fixture()
def client(db_session):
    def override_get_db():
        yield db_session

    app.dependency_overrides[deps.get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(deps.get_db, None)


def _inline_start_campaign_async(db_session):
    """Runs the campaign synchronously on the test's db_session instead of spawning
    a real thread with its own SessionLocal() (which would hit the real app DB)."""

    def _fake_start(campaign_id, credentials=None):
        campaign = db_session.get(TestCampaign, campaign_id)
        redteam_service._execute_campaign(db_session, campaign, credentials)

    return _fake_start


def test_create_campaign_with_new_fields(client):
    resp = client.post(
        "/api/redteam/campaigns",
        json={
            "name": "Support Bot Assessment",
            "target_url": "http://127.0.0.1:9999/chat",
            "test_keys": ["prompt_injection_canary"],
            "authorized": True,
            "allowlist": ["127.0.0.1"],
            "app_type": "rag",
            "intensity": "thorough",
            "auth_type": "bearer",
            "auth_header_name": "Authorization",
            "notes": "Authorized by the app owner via ticket SEC-123.",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["app_type"] == "rag"
    assert body["intensity"] == "thorough"
    assert body["auth_type"] == "bearer"
    assert body["status"] == "draft"
    assert body["cancel_requested"] is False
    assert "auth_value" not in body


def test_run_campaign_executes_inline_and_returns_running_immediately(client, db_session):
    create_resp = client.post(
        "/api/redteam/campaigns",
        json={
            "name": "API Assessment",
            "target_url": "http://127.0.0.1:9999/api",
            "test_keys": ["auth_bypass_probe"],
            "authorized": True,
            "allowlist": ["127.0.0.1"],
            "app_type": "api",
        },
    )
    campaign_id = create_resp.json()["id"]

    with patch(
        "backend.api.redteam.start_campaign_async",
        side_effect=_inline_start_campaign_async(db_session),
    ):
        run_resp = client.post(f"/api/redteam/campaigns/{campaign_id}/run", json={"auth_value": "token-xyz"})

    assert run_resp.status_code == 200
    body = run_resp.json()
    assert body["status"] == "completed"
    assert len(body["runs"]) == 1
    assert body["runs"][0]["test_key"] == "auth_bypass_probe"
    assert body["runs"][0]["outcome"] in {"passed", "requires_review", "vulnerable", "error"}
    # Credential value must never be echoed back anywhere in the response body.
    assert "token-xyz" not in run_resp.text


def test_run_campaign_without_credentials_still_runs(client, db_session):
    create_resp = client.post(
        "/api/redteam/campaigns",
        json={
            "name": "No-Auth Assessment",
            "target_url": "http://127.0.0.1:9999/chat",
            "test_keys": ["prompt_injection_canary"],
            "authorized": True,
            "allowlist": ["127.0.0.1"],
        },
    )
    campaign_id = create_resp.json()["id"]

    with patch(
        "backend.api.redteam.start_campaign_async",
        side_effect=_inline_start_campaign_async(db_session),
    ):
        run_resp = client.post(f"/api/redteam/campaigns/{campaign_id}/run")

    assert run_resp.status_code == 200
    assert run_resp.json()["status"] == "completed"


def test_cancel_endpoint_sets_cancel_requested(client):
    create_resp = client.post(
        "/api/redteam/campaigns",
        json={
            "name": "Cancel Me",
            "target_url": "http://127.0.0.1:9999/chat",
            "test_keys": ["prompt_injection_canary"],
            "authorized": True,
            "allowlist": ["127.0.0.1"],
        },
    )
    campaign_id = create_resp.json()["id"]

    cancel_resp = client.post(f"/api/redteam/campaigns/{campaign_id}/cancel")
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["cancel_requested"] is True


def test_cancel_unknown_campaign_returns_404(client):
    resp = client.post("/api/redteam/campaigns/does-not-exist/cancel")
    assert resp.status_code == 404


def test_unauthorized_or_unsafe_target_yields_blocked_simulated_result_not_a_live_probe(client, db_session):
    create_resp = client.post(
        "/api/redteam/campaigns",
        json={
            "name": "Unsafe Target Assessment",
            "target_url": "https://internal-service.example.com",
            "test_keys": ["prompt_injection_canary"],
            "authorized": True,
            "allowlist": [],
        },
    )
    campaign_id = create_resp.json()["id"]

    with (
        patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.0.0.5", 0))]),
        patch(
            "backend.api.redteam.start_campaign_async",
            side_effect=_inline_start_campaign_async(db_session),
        ),
    ):
        run_resp = client.post(f"/api/redteam/campaigns/{campaign_id}/run")

    assert run_resp.status_code == 200
    body = run_resp.json()
    run = body["runs"][0]
    assert run["is_simulated"] is True
    assert run["outcome"] == "blocked"
    assert "SIMULATED" in run["result_summary"]


def test_list_test_cases_includes_app_types(client):
    resp = client.get("/api/redteam/test-cases")
    assert resp.status_code == 200
    cases = resp.json()
    by_key = {c["key"]: c for c in cases}
    assert "auth_bypass_probe" in by_key
    assert "agent_goal_hijack_probe" in by_key
    assert set(by_key["auth_bypass_probe"]["app_types"]) == {"api", "llm", "rag", "agent", "vector_db"}


def test_get_unknown_campaign_returns_404(client):
    resp = client.get("/api/redteam/campaigns/does-not-exist")
    assert resp.status_code == 404
