"""Minimal GitHub REST API client for the remediation orchestrator.

Hard safety invariants (enforced here, not just by convention):
  - No function in this module merges a pull request. That capability does
    not exist in this codebase at all.
  - `commit_file` refuses to write to anything other than a
    `remediation/reconx-*` branch — it can never commit to the base/default
    branch directly.
  - The token is read from the environment at call time, never logged,
    never persisted, and never returned to a caller.

All network calls go through `requests` (already a project dependency) and
are read/write only against the GitHub Contents/Git/Pulls REST API — no git
clone, no shell exec.
"""

import base64
import os

try:
    import requests
except ImportError:  # pragma: no cover - optional dependency
    requests = None

API_ROOT = "https://api.github.com"
TIMEOUT_SECONDS = 10
REMEDIATION_BRANCH_PREFIX = "remediation/reconx-"


class GitHubNotConfigured(RuntimeError):
    pass


class GitHubApiError(RuntimeError):
    pass


def token_configured() -> bool:
    return bool(os.environ.get("GITHUB_TOKEN"))


def _headers() -> dict:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise GitHubNotConfigured("GITHUB_TOKEN is not configured on the server.")
    return {
        "Authorization": f"token {token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def _require_requests():
    if requests is None:  # pragma: no cover - optional dependency
        raise GitHubApiError("The 'requests' library is unavailable.")


def get_file(repo_full_name: str, path: str, ref: str) -> dict | None:
    """Read-only file fetch. Returns {content, sha} or None if not found."""
    _require_requests()
    url = f"{API_ROOT}/repos/{repo_full_name}/contents/{path}"
    resp = requests.get(url, headers=_headers(), params={"ref": ref}, timeout=TIMEOUT_SECONDS)
    if resp.status_code == 404:
        return None
    if not resp.ok:
        raise GitHubApiError(f"GET {path}@{ref} failed: {resp.status_code} {resp.text[:200]}")
    data = resp.json()
    content = base64.b64decode(data.get("content", "")).decode("utf-8", errors="replace")
    return {"content": content, "sha": data.get("sha", "")}


def list_repo_manifests(repo_full_name: str, ref: str) -> list[dict]:
    """Best-effort read of common dependency manifests at the repo root."""
    manifests = []
    for candidate in ("requirements.txt", "package.json", "pyproject.toml"):
        try:
            found = get_file(repo_full_name, candidate, ref)
        except GitHubApiError:
            continue
        if found:
            manifests.append({"path": candidate, "content": found["content"][:4000]})
    return manifests


def get_default_branch_sha(repo_full_name: str, branch: str) -> str:
    _require_requests()
    url = f"{API_ROOT}/repos/{repo_full_name}/git/ref/heads/{branch}"
    resp = requests.get(url, headers=_headers(), timeout=TIMEOUT_SECONDS)
    if not resp.ok:
        raise GitHubApiError(f"Could not resolve branch '{branch}': {resp.status_code} {resp.text[:200]}")
    return resp.json()["object"]["sha"]


def create_branch(repo_full_name: str, from_sha: str, new_branch: str) -> None:
    if not new_branch.startswith(REMEDIATION_BRANCH_PREFIX):
        raise GitHubApiError(
            f"Refusing to create branch '{new_branch}' — remediation branches must start with "
            f"'{REMEDIATION_BRANCH_PREFIX}'."
        )
    _require_requests()
    url = f"{API_ROOT}/repos/{repo_full_name}/git/refs"
    resp = requests.post(
        url,
        headers=_headers(),
        json={"ref": f"refs/heads/{new_branch}", "sha": from_sha},
        timeout=TIMEOUT_SECONDS,
    )
    if resp.status_code == 422 and "already exists" in resp.text:
        return  # idempotent retry
    if not resp.ok:
        raise GitHubApiError(f"Could not create branch '{new_branch}': {resp.status_code} {resp.text[:200]}")


def commit_file(repo_full_name: str, branch: str, path: str, content: str, message: str, sha: str | None) -> dict:
    """Commit new file content to `branch` only. Never targets a default/base branch."""
    if not branch.startswith(REMEDIATION_BRANCH_PREFIX):
        raise GitHubApiError(
            f"Refusing to commit to branch '{branch}' — remediation commits must target a branch "
            f"starting with '{REMEDIATION_BRANCH_PREFIX}', never the base/default branch."
        )
    _require_requests()
    url = f"{API_ROOT}/repos/{repo_full_name}/contents/{path}"
    body = {
        "message": message,
        "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
        "branch": branch,
    }
    if sha:
        body["sha"] = sha
    resp = requests.put(url, headers=_headers(), json=body, timeout=TIMEOUT_SECONDS)
    if not resp.ok:
        raise GitHubApiError(f"Could not commit to '{path}' on '{branch}': {resp.status_code} {resp.text[:200]}")
    return resp.json()


def open_pull_request(repo_full_name: str, head: str, base: str, title: str, body: str) -> dict:
    """Opens a PR. Never merges — there is no merge function in this module."""
    _require_requests()
    url = f"{API_ROOT}/repos/{repo_full_name}/pulls"
    resp = requests.post(
        url,
        headers=_headers(),
        json={"title": title, "head": head, "base": base, "body": body},
        timeout=TIMEOUT_SECONDS,
    )
    if not resp.ok:
        raise GitHubApiError(f"Could not open PR {head}->{base}: {resp.status_code} {resp.text[:200]}")
    return resp.json()


def get_pull_request(repo_full_name: str, number: int) -> dict:
    """Read-only PR status lookup — never used to decide anything beyond display."""
    _require_requests()
    url = f"{API_ROOT}/repos/{repo_full_name}/pulls/{number}"
    resp = requests.get(url, headers=_headers(), timeout=TIMEOUT_SECONDS)
    if not resp.ok:
        raise GitHubApiError(f"Could not fetch PR #{number}: {resp.status_code} {resp.text[:200]}")
    return resp.json()
