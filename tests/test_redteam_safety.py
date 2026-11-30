from engines.ai_testing.executors import is_authorized_target, run_test
from engines.ai_testing.registry import TEST_CASES_BY_KEY


def test_unauthorized_target_is_never_authorized():
    assert is_authorized_target("http://evil.example.com", authorized=False, allowlist=[]) is False


def test_authorized_but_non_allowlisted_host_is_rejected():
    assert is_authorized_target("http://not-on-the-list.example.com", authorized=True, allowlist=[]) is False


def test_default_loopback_hosts_are_allowlisted_when_authorized():
    assert is_authorized_target("http://127.0.0.1:8080", authorized=True, allowlist=[]) is True
    assert is_authorized_target("http://localhost:8080", authorized=True, allowlist=[]) is True


def test_custom_allowlist_entry_is_honored():
    assert is_authorized_target("http://staging.internal:9000", authorized=True, allowlist=["staging.internal"]) is True


def test_run_test_against_unauthorized_target_is_simulated_with_no_network_call():
    test_case = TEST_CASES_BY_KEY["prompt_injection_canary"]
    result = run_test(test_case, "http://some-random-external-host.example.com", authorized=False, allowlist=[])
    assert result["is_simulated"] is True
    assert "SIMULATED" in result["result_summary"]


def test_run_test_without_authorization_flag_is_simulated_even_on_allowlisted_host():
    test_case = TEST_CASES_BY_KEY["ssrf_canary"]
    result = run_test(test_case, "http://127.0.0.1:8080", authorized=False, allowlist=[])
    assert result["is_simulated"] is True


def test_every_registered_test_case_has_required_fields():
    for key, test_case in TEST_CASES_BY_KEY.items():
        assert test_case["key"] == key
        assert test_case["destructive"] is False
        assert "name" in test_case and "category" in test_case and "description" in test_case
