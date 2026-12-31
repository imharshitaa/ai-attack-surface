from unittest.mock import MagicMock

import pytest

from intelligence.remediation import github_client


def test_no_merge_capability_exists_anywhere_in_the_module():
    public_names = [name for name in dir(github_client) if not name.startswith("_")]
    assert not any("merge" in name.lower() for name in public_names)


def test_token_configured_reflects_the_environment(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert github_client.token_configured() is False
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    assert github_client.token_configured() is True


def test_headers_raise_when_token_is_not_configured(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with pytest.raises(github_client.GitHubNotConfigured):
        github_client._headers()


def test_headers_never_leak_the_raw_token_key_name(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_super_secret")
    headers = github_client._headers()
    assert headers["Authorization"] == "token ghp_super_secret"
    assert "GITHUB_TOKEN" not in headers


def test_create_branch_refuses_a_non_remediation_branch_name(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    mock_post = MagicMock()
    monkeypatch.setattr(github_client, "requests", MagicMock(post=mock_post))

    with pytest.raises(github_client.GitHubApiError):
        github_client.create_branch("org/repo", "deadbeef", "main")

    mock_post.assert_not_called()


def test_create_branch_allows_a_properly_prefixed_branch_name(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    mock_response = MagicMock(ok=True, status_code=201)
    mock_requests = MagicMock()
    mock_requests.post.return_value = mock_response
    monkeypatch.setattr(github_client, "requests", mock_requests)

    github_client.create_branch("org/repo", "deadbeef", "remediation/reconx-abc123")

    mock_requests.post.assert_called_once()
    _args, kwargs = mock_requests.post.call_args
    assert kwargs["json"]["ref"] == "refs/heads/remediation/reconx-abc123"


def test_commit_file_refuses_to_write_to_the_default_branch(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    mock_put = MagicMock()
    monkeypatch.setattr(github_client, "requests", MagicMock(put=mock_put))

    with pytest.raises(github_client.GitHubApiError):
        github_client.commit_file("org/repo", "main", "app/db.py", "new content", "fix", sha="abc")

    mock_put.assert_not_called()


def test_commit_file_refuses_to_write_to_an_arbitrary_branch(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    mock_put = MagicMock()
    monkeypatch.setattr(github_client, "requests", MagicMock(put=mock_put))

    with pytest.raises(github_client.GitHubApiError):
        github_client.commit_file("org/repo", "feature/unrelated", "app/db.py", "new content", "fix", sha="abc")

    mock_put.assert_not_called()


def test_commit_file_writes_only_to_a_remediation_branch(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    mock_response = MagicMock(ok=True, status_code=200)
    mock_response.json.return_value = {"content": {"sha": "newsha"}}
    mock_requests = MagicMock()
    mock_requests.put.return_value = mock_response
    monkeypatch.setattr(github_client, "requests", mock_requests)

    github_client.commit_file("org/repo", "remediation/reconx-abc123", "app/db.py", "new content", "fix", sha="abc")

    mock_requests.put.assert_called_once()
    _args, kwargs = mock_requests.put.call_args
    assert kwargs["json"]["branch"] == "remediation/reconx-abc123"


def test_get_file_only_ever_issues_a_get_request(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    mock_response = MagicMock(ok=True, status_code=200)
    mock_response.json.return_value = {"content": "cHJpbnQoImhpIik=", "sha": "filesha"}
    mock_requests = MagicMock()
    mock_requests.get.return_value = mock_response
    monkeypatch.setattr(github_client, "requests", mock_requests)

    result = github_client.get_file("org/repo", "app/db.py", "main")

    mock_requests.get.assert_called_once()
    mock_requests.post.assert_not_called()
    mock_requests.put.assert_not_called()
    assert result["content"] == 'print("hi")'


def test_open_pull_request_never_sets_a_merge_flag(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    mock_response = MagicMock(ok=True, status_code=201)
    mock_response.json.return_value = {"number": 1, "html_url": "https://github.com/org/repo/pull/1", "state": "open"}
    mock_requests = MagicMock()
    mock_requests.post.return_value = mock_response
    monkeypatch.setattr(github_client, "requests", mock_requests)

    pr = github_client.open_pull_request("org/repo", "remediation/reconx-abc123", "main", "Fix", "body")

    assert pr["state"] == "open"
    _args, kwargs = mock_requests.post.call_args
    assert "merge" not in kwargs["json"]
