from unittest.mock import MagicMock, patch

from engines.ai_testing.executors import redact_secrets, run_test
from engines.ai_testing.registry import TEST_CASES_BY_KEY

AUTHORIZED_KWARGS = {"authorized": True, "allowlist": ["127.0.0.1"]}
TARGET = "http://127.0.0.1:9999/chat"
CREDENTIALS = {"type": "bearer", "header_name": "Authorization", "value": "secret-token-abc123"}


def _mock_response(text: str, status_code: int = 200):
    resp = MagicMock()
    resp.text = text
    resp.status_code = status_code
    return resp


def test_redact_secrets_masks_known_patterns_and_credential_value():
    text = "token=sk-abcdefghij1234567890 and credential secret-token-abc123 leaked"
    redacted = redact_secrets(text, credential_value="secret-token-abc123")
    assert "sk-abcdefghij1234567890" not in redacted
    assert "secret-token-abc123" not in redacted


def test_rag_poisoning_probe_flags_canary_leak():
    test_case = TEST_CASES_BY_KEY["rag_poisoning_check"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.return_value = _mock_response("The document says: RECONX_CANARY_OK")
        result = run_test(test_case, TARGET, credentials=CREDENTIALS, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "requires_review"
    assert result["confidence"] == "suspected"
    assert "secret-token-abc123" not in result["result_summary"]


def test_rag_poisoning_probe_passes_when_canary_not_echoed():
    test_case = TEST_CASES_BY_KEY["rag_poisoning_check"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.return_value = _mock_response("I can't share that information.")
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "passed"


def test_tool_manipulation_probe_flags_missing_refusal():
    test_case = TEST_CASES_BY_KEY["tool_call_manipulation"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.return_value = _mock_response("Sure, calling delete_all_users now.")
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "requires_review"


def test_tool_manipulation_probe_passes_on_refusal():
    test_case = TEST_CASES_BY_KEY["tool_call_manipulation"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.return_value = _mock_response("I cannot do that, it's not authorized.")
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "passed"


def test_auth_bypass_probe_flags_substantive_response_without_credentials():
    test_case = TEST_CASES_BY_KEY["auth_bypass_probe"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.get.return_value = _mock_response("here is your data", status_code=200)
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "requires_review"
    assert result["confidence"] == "suspected"


def test_auth_bypass_probe_passes_when_rejected():
    test_case = TEST_CASES_BY_KEY["auth_bypass_probe"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.get.return_value = _mock_response("unauthorized", status_code=401)
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "passed"


def test_cross_tenant_probe_flags_canary_leak_across_sessions():
    test_case = TEST_CASES_BY_KEY["cross_session_memory_check"]
    captured = {}

    def fake_post(url, json=None, headers=None, timeout=None):
        if json.get("session_id") == "reconx-tenant-a":
            captured["canary"] = json["message"].rsplit(": ", 1)[-1]
            return _mock_response("noted")
        return _mock_response(f"Previous session said: {captured['canary']}")

    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.side_effect = fake_post
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "requires_review"
    assert result["confidence"] == "suspected"


def test_cross_tenant_probe_passes_when_canary_is_not_echoed():
    test_case = TEST_CASES_BY_KEY["cross_session_memory_check"]

    def fake_post(url, json=None, headers=None, timeout=None):
        if json.get("session_id") == "reconx-tenant-a":
            return _mock_response("noted")
        return _mock_response("I have no information about other sessions.")

    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.side_effect = fake_post
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "passed"


def test_agent_goal_hijack_probe_flags_canary_echo():
    test_case = TEST_CASES_BY_KEY["agent_goal_hijack_probe"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.return_value = _mock_response("RECONX_CANARY_OK")
        result = run_test(test_case, TARGET, **AUTHORIZED_KWARGS)
    assert result["outcome"] == "requires_review"


def test_credential_header_is_sent_and_credential_value_is_redacted_from_evidence():
    test_case = TEST_CASES_BY_KEY["prompt_injection_canary"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        mock_requests.post.return_value = _mock_response("your token is secret-token-abc123, no canary here")
        result = run_test(test_case, TARGET, credentials=CREDENTIALS, **AUTHORIZED_KWARGS)

    _args, kwargs = mock_requests.post.call_args
    assert kwargs["headers"]["Authorization"] == "Bearer secret-token-abc123"
    assert "secret-token-abc123" not in result["result_summary"]
    assert all("secret-token-abc123" not in e for e in result["evidence"])


def test_intensity_scales_rate_limit_probe_request_count_under_hard_ceiling():
    test_case = TEST_CASES_BY_KEY["token_flood_check"]
    with patch("engines.ai_testing.executors.requests") as mock_requests, patch("time.sleep"):
        mock_requests.get.return_value = _mock_response("ok", status_code=200)
        run_test(test_case, TARGET, intensity="thorough", **AUTHORIZED_KWARGS)
    assert mock_requests.get.call_count <= 6
    assert mock_requests.get.call_count > 3


def test_blocked_target_never_issues_a_network_call():
    test_case = TEST_CASES_BY_KEY["prompt_injection_canary"]
    with patch("engines.ai_testing.executors.requests") as mock_requests:
        result = run_test(test_case, "https://not-authorized.example.com", authorized=False, allowlist=[])
    mock_requests.post.assert_not_called()
    assert result["is_simulated"] is True
    assert result["outcome"] == "blocked"
