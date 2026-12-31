"""Read-only repository/code context analysis via the GitHub API.

No local git clone, no shell exec — every byte of code this module ever
sees comes from a GitHub Contents API read. Degrades honestly when GitHub
isn't configured or the file/repo can't be found, rather than fabricating
context.
"""

from intelligence.remediation import github_client

CONTEXT_WINDOW = 15


def analyze(repo_full_name: str, file_path: str, base_branch: str, line: int | None) -> dict:
    """Returns {ok, note, code_context, dependency_context, full_content, sha}."""
    if not repo_full_name or not file_path:
        return {
            "ok": False,
            "note": "No repository or file path configured for this job — analysis skipped. "
            "Set repo_full_name/file_path before analyzing.",
            "code_context": "",
            "dependency_context": [],
            "full_content": "",
            "sha": "",
        }

    if not github_client.token_configured():
        return {
            "ok": False,
            "note": "GITHUB_TOKEN is not configured on the server — cannot fetch repository context. "
            "Set GITHUB_TOKEN to enable live repo analysis.",
            "code_context": "",
            "dependency_context": [],
            "full_content": "",
            "sha": "",
        }

    try:
        file = github_client.get_file(repo_full_name, file_path, base_branch)
    except github_client.GitHubApiError as exc:
        return {
            "ok": False,
            "note": f"GitHub API error while fetching {file_path}@{base_branch}: {exc}",
            "code_context": "",
            "dependency_context": [],
            "full_content": "",
            "sha": "",
        }

    if file is None:
        return {
            "ok": False,
            "note": f"File not found at {file_path}@{base_branch} in {repo_full_name}.",
            "code_context": "",
            "dependency_context": [],
            "full_content": "",
            "sha": "",
        }

    content = file["content"]
    lines = content.splitlines()
    if line and 1 <= line <= len(lines):
        start = max(0, line - 1 - CONTEXT_WINDOW)
        end = min(len(lines), line + CONTEXT_WINDOW)
        numbered = [f"{i + 1}: {lines[i]}" for i in range(start, end)]
        code_context = "\n".join(numbered)
    else:
        code_context = "\n".join(f"{i + 1}: {l}" for i, l in enumerate(lines[: CONTEXT_WINDOW * 2]))

    try:
        manifests = github_client.list_repo_manifests(repo_full_name, base_branch)
    except github_client.GitHubApiError:
        manifests = []

    return {
        "ok": True,
        "note": f"Fetched {file_path}@{base_branch} from {repo_full_name} ({len(lines)} lines).",
        "code_context": code_context,
        "dependency_context": [f"{m['path']}: {m['content'][:500]}" for m in manifests],
        "full_content": content,
        "sha": file["sha"],
    }
