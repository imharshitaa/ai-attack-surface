from unittest.mock import patch

from engines.ai_testing.target_safety import validate_target_url


def test_unauthorized_campaign_is_always_rejected():
    ok, reason = validate_target_url("https://example.com", authorized=False, allowlist=[])
    assert ok is False
    assert "authorized" in reason.lower()


def test_empty_target_url_is_rejected():
    ok, reason = validate_target_url("", authorized=True, allowlist=[])
    assert ok is False
    assert "no target url" in reason.lower()


def test_non_http_scheme_is_rejected():
    ok, reason = validate_target_url("ftp://example.com/file", authorized=True, allowlist=[])
    assert ok is False
    assert "scheme" in reason.lower()


def test_default_loopback_hosts_bypass_dns_resolution():
    with patch("socket.getaddrinfo") as mock_getaddrinfo:
        ok, reason = validate_target_url("http://127.0.0.1:8080", authorized=True, allowlist=[])
        assert ok is True
        assert reason == ""
        mock_getaddrinfo.assert_not_called()


def test_custom_allowlist_entry_bypasses_dns_resolution():
    with patch("socket.getaddrinfo") as mock_getaddrinfo:
        ok, _reason = validate_target_url(
            "http://staging.internal:9000", authorized=True, allowlist=["staging.internal"]
        )
        assert ok is True
        mock_getaddrinfo.assert_not_called()


def test_public_ip_is_allowed():
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
        ok, reason = validate_target_url("https://example.com", authorized=True, allowlist=[])
        assert ok is True
        assert reason == ""


def test_private_ip_is_rejected():
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("10.0.0.5", 0))]):
        ok, reason = validate_target_url("https://internal.example.com", authorized=True, allowlist=[])
        assert ok is False
        assert "10.0.0.5" in reason


def test_cloud_metadata_link_local_ip_is_rejected():
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("169.254.169.254", 0))]):
        ok, reason = validate_target_url("http://metadata.example.com", authorized=True, allowlist=[])
        assert ok is False
        assert "169.254.169.254" in reason


def test_loopback_ip_behind_a_non_allowlisted_hostname_is_rejected():
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 0))]):
        ok, reason = validate_target_url("http://sneaky.example.com", authorized=True, allowlist=[])
        assert ok is False
        assert "127.0.0.1" in reason


def test_unresolvable_host_is_rejected():
    import socket

    with patch("socket.getaddrinfo", side_effect=socket.gaierror("Name or service not known")):
        ok, reason = validate_target_url("https://does-not-exist.invalid", authorized=True, allowlist=[])
        assert ok is False
        assert "could not resolve" in reason.lower()
