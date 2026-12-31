import pytest
from fastapi.testclient import TestClient

from backend.api import deps
from backend.main import app
from backend.services import remediation_orchestrator_service as orchestrator
from intelligence.remediation import github_client
from intelligence.remediation.patch_generator import PatchResult

SAMPLE_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "ExampleScanner",
                    "rules": [
                        {
                            "id": "python/sql-injection",
                            "name": "SqlInjection",
                            "shortDescription": {"text": "SQL Injection"},
                            "fullDescription": {"text": "User input flows into a raw SQL query."},
                            "properties": {"tags": ["security", "CWE-89"]},
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "python/sql-injection",
                    "level": "error",
                    "message": {"text": "Unsanitized input used in SQL query."},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app/db.py"},
                                "region": {"startLine": 6},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}

ORIGINAL_PY = (
    "import sqlite3\n"
    "\n"
    "def get_user(user_id):\n"
    '    conn = sqlite3.connect("app.db")\n'
    "    cursor = conn.cursor()\n"
    '    query = "SELECT * FROM users WHERE id = " + user_id\n'
    "    cursor.execute(query)\n"
    "    return cursor.fetchone()"
)

CLEAN_DIFF = (
    "--- a/app/db.py\n"
    "+++ b/app/db.py\n"
    "@@ -6,2 +6,2 @@\n"
    '-    query = "SELECT * FROM users WHERE id = " + user_id\n'
    "-    cursor.execute(query)\n"
    '+    query = "SELECT * FROM users WHERE id = ?"\n'
    "+    cursor.execute(query, (user_id,))\n"
)

VALID_TESTS = "def test_get_user_is_parameterized():\n    assert True\n"


@pytest.fixture()
def client(db_session):
    def override_get_db():
        yield db_session

    app.dependency_overrides[deps.get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(deps.get_db, None)


def _import_job(client, monkeypatch, repo_full_name=None, file_path=None):
    body = {"sarif": SAMPLE_SARIF}
    if repo_full_name:
        body["repo_full_name"] = repo_full_name
        body["base_branch"] = "main"
    resp = client.post("/api/remediation-jobs/import/sarif", json=body)
    assert resp.status_code == 200
    data = resp.json()
    assert data["imported"] == 1
    job = data["jobs"][0]
    if file_path:
        job["file_path"] = file_path
    return job


def test_import_sarif_creates_a_queued_job(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)
    assert job["status"] == "queued"
    assert job["source"] == "sarif"
    assert job["severity"] == "High"


def test_reimporting_the_same_sarif_document_is_deduped(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    first = client.post("/api/remediation-jobs/import/sarif", json={"sarif": SAMPLE_SARIF}).json()
    second = client.post("/api/remediation-jobs/import/sarif", json={"sarif": SAMPLE_SARIF}).json()
    assert first["imported"] == 1
    assert second["imported"] == 0
    assert second["skipped_duplicates"] == 1


def test_sync_reconx_findings_with_no_findings_is_a_no_op(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    resp = client.post("/api/remediation-jobs/sync")
    assert resp.status_code == 200
    assert resp.json() == []


def test_triage_sets_an_explainable_risk_score(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)
    resp = client.post(f"/api/remediation-jobs/{job['id']}/triage")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "triaged"
    assert data["risk_score"] > 0
    assert "[" in data["risk_explanation"]  # JSON-encoded reasons list


def test_analyze_degrades_honestly_when_no_repo_is_configured(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)  # no repo_full_name set
    resp = client.post(f"/api/remediation-jobs/{job['id']}/analyze")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "analyzed"
    assert "No repository or file path configured" in data["analysis_note"]
    assert data["code_context"] == ""


def test_analyze_degrades_honestly_when_github_token_missing(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch, repo_full_name="org/repo")
    resp = client.post(
        f"/api/remediation-jobs/{job['id']}/analyze",
        json={"repo_full_name": "org/repo", "base_branch": "main", "file_path": "app/db.py"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "GITHUB_TOKEN is not configured" in data["analysis_note"]


def test_generate_patch_falls_back_when_no_llm_provider_is_configured(client, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)
    resp = client.post(f"/api/remediation-jobs/{job['id']}/generate-patch")
    assert resp.status_code == 200
    data = resp.json()
    assert data["is_fallback"] is True
    assert data["ai_provider"] == "fallback_template"
    assert data["diff"] == ""


def test_validate_fails_when_no_patch_was_generated(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)
    client.post(f"/api/remediation-jobs/{job['id']}/generate-patch")  # fallback -> empty diff
    resp = client.post(f"/api/remediation-jobs/{job['id']}/validate")
    assert resp.status_code == 200
    data = resp.json()
    assert data["validation_status"] == "failed"
    assert data["status"] == "failed"


def test_create_pr_is_blocked_when_validation_has_not_passed(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)
    client.post(f"/api/remediation-jobs/{job['id']}/generate-patch")
    client.post(f"/api/remediation-jobs/{job['id']}/validate")
    client.post(f"/api/remediation-jobs/{job['id']}/authorize", json={"authorized": True})

    resp = client.post(f"/api/remediation-jobs/{job['id']}/create-pr")
    assert resp.status_code == 400
    assert "validation" in resp.json()["detail"].lower()


def test_create_pr_is_blocked_when_not_authorized(client, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    job = _import_job(client, monkeypatch, repo_full_name="org/repo")

    monkeypatch.setattr(
        github_client, "get_file", lambda *a, **k: {"content": ORIGINAL_PY, "sha": "filesha"}
    )
    monkeypatch.setattr(github_client, "list_repo_manifests", lambda *a, **k: [])
    client.post(
        f"/api/remediation-jobs/{job['id']}/analyze",
        json={"repo_full_name": "org/repo", "base_branch": "main", "file_path": "app/db.py"},
    )
    monkeypatch.setattr(
        orchestrator,
        "ai_generate_patch",
        lambda *a, **k: PatchResult(
            diff=CLEAN_DIFF, explanation="fix", suggested_tests=VALID_TESTS, confidence=0.9, provider="test", is_fallback=False
        ),
    )
    client.post(f"/api/remediation-jobs/{job['id']}/generate-patch")
    client.post(f"/api/remediation-jobs/{job['id']}/validate")
    # Deliberately not authorizing.

    resp = client.post(f"/api/remediation-jobs/{job['id']}/create-pr")
    assert resp.status_code == 400
    assert "authoriz" in resp.json()["detail"].lower()


def test_full_pipeline_through_pr_creation_and_verification(client, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_test123")
    job = _import_job(client, monkeypatch, repo_full_name="org/repo")

    client.post(f"/api/remediation-jobs/{job['id']}/triage")

    monkeypatch.setattr(
        github_client, "get_file", lambda *a, **k: {"content": ORIGINAL_PY, "sha": "filesha"}
    )
    monkeypatch.setattr(github_client, "list_repo_manifests", lambda *a, **k: [])
    analyze_resp = client.post(
        f"/api/remediation-jobs/{job['id']}/analyze",
        json={"repo_full_name": "org/repo", "base_branch": "main", "file_path": "app/db.py"},
    )
    assert analyze_resp.status_code == 200

    monkeypatch.setattr(
        orchestrator,
        "ai_generate_patch",
        lambda *a, **k: PatchResult(
            diff=CLEAN_DIFF, explanation="fix", suggested_tests=VALID_TESTS, confidence=0.9, provider="test", is_fallback=False
        ),
    )
    generate_resp = client.post(f"/api/remediation-jobs/{job['id']}/generate-patch")
    assert generate_resp.status_code == 200
    assert generate_resp.json()["is_fallback"] is False

    validate_resp = client.post(f"/api/remediation-jobs/{job['id']}/validate")
    assert validate_resp.status_code == 200
    assert validate_resp.json()["validation_status"] == "passed"

    authorize_resp = client.post(f"/api/remediation-jobs/{job['id']}/authorize", json={"authorized": True})
    assert authorize_resp.json()["authorized"] is True

    monkeypatch.setattr(github_client, "get_default_branch_sha", lambda *a, **k: "basesha123")
    created_branches = []
    committed = []

    def fake_create_branch(repo, from_sha, new_branch):
        assert new_branch.startswith(github_client.REMEDIATION_BRANCH_PREFIX)
        created_branches.append(new_branch)

    def fake_commit_file(repo, branch, path, content, message, sha):
        assert branch.startswith(github_client.REMEDIATION_BRANCH_PREFIX)
        committed.append((branch, path))
        return {"content": {"sha": "newsha"}}

    def fake_open_pr(repo, head, base, title, body):
        assert head.startswith(github_client.REMEDIATION_BRANCH_PREFIX)
        assert base == "main"
        assert "not been merged" in body
        return {"number": 7, "html_url": "https://github.com/org/repo/pull/7", "state": "open"}

    monkeypatch.setattr(github_client, "create_branch", fake_create_branch)
    monkeypatch.setattr(github_client, "commit_file", fake_commit_file)
    monkeypatch.setattr(github_client, "open_pull_request", fake_open_pr)

    pr_resp = client.post(f"/api/remediation-jobs/{job['id']}/create-pr")
    assert pr_resp.status_code == 200
    pr_data = pr_resp.json()
    assert pr_data["status"] == "pr_open"
    assert pr_data["pr_number"] == 7
    assert pr_data["github_branch"].startswith(github_client.REMEDIATION_BRANCH_PREFIX)
    assert created_branches and committed

    # Merge state is surfaced for display only — it must never, by itself, flip verified=True.
    monkeypatch.setattr(
        github_client, "get_pull_request", lambda *a, **k: {"state": "closed", "merged": True}
    )
    verify_resp = client.post(f"/api/remediation-jobs/{job['id']}/verify")
    assert verify_resp.status_code == 200
    verify_data = verify_resp.json()
    assert verify_data["status"] != "verified"
    assert verify_data["verification_status"] == "unresolved"
    assert "merged" in verify_data["verification_note"]
    assert "No linked asset" in verify_data["verification_note"]


def test_metrics_reflect_jobs_in_the_queue(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)
    client.post(f"/api/remediation-jobs/{job['id']}/triage")

    resp = client.get("/api/remediation-jobs/metrics")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_jobs"] == 1
    assert data["jobs_by_status"]["triaged"] == 1


def test_timeline_records_every_pipeline_transition(client, monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    job = _import_job(client, monkeypatch)
    client.post(f"/api/remediation-jobs/{job['id']}/triage")

    resp = client.get(f"/api/remediation-jobs/{job['id']}/timeline")
    assert resp.status_code == 200
    events = resp.json()
    event_types = [e["event_type"] for e in events]
    assert "ingested" in event_types
    assert "triaged" in event_types
