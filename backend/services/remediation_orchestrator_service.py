"""Orchestrates the AI-powered remediation pipeline.

Ingest -> triage -> analyze -> generate patch -> validate -> authorize ->
create PR -> verify. Each step is an explicit, separately-committed
transition triggered by the API layer (mirrors redteam_service.py /
remediation_service.py) — nothing auto-advances silently, and every step
appends a RemediationTimelineEvent for a full audit trail in the UI.

`create_pr` is the one hard safety gate in this module: it refuses to touch
GitHub unless validation has passed AND an operator has explicitly
authorized the write AND a token is configured. It targets only a
`remediation/reconx-*` branch via `github_client` (which itself refuses
anything else) and never merges.
"""

import json
from collections import Counter

from sqlalchemy.orm import Session

from backend.models.asset import AIAsset
from backend.models.finding import SecurityFinding
from backend.models.remediation_job import RemediationJob, RemediationTimelineEvent
from backend.services.ids import random_id
from engines.vulnerability import sarif as sarif_engine
from engines.vulnerability.triage import compute_priority
from intelligence.remediation import code_analyzer, github_client
from intelligence.remediation.patch_generator import generate_patch as ai_generate_patch
from intelligence.remediation.validator import apply_patch_in_memory
from intelligence.remediation.validator import run_all as run_validation
from intelligence.remediation.verifier import attempt_verify


class RemediationBlockedError(Exception):
    """A pipeline step was attempted without its required preconditions."""


def _add_event(db: Session, job: RemediationJob, event_type: str, message: str) -> None:
    db.add(RemediationTimelineEvent(id=random_id(), job_id=job.id, event_type=event_type, message=message))


def _existing_fingerprints(db: Session) -> set[str]:
    return {fp for (fp,) in db.query(RemediationJob.external_fingerprint).all() if fp}


def _create_job_from_normalized(db: Session, item: dict) -> RemediationJob:
    job = RemediationJob(
        id=random_id(),
        finding_id=item.get("finding_id"),
        source=item["source"],
        external_fingerprint=item["external_fingerprint"],
        title=item["title"],
        description=item.get("description", ""),
        category=item.get("category", ""),
        severity=item.get("severity", "Medium"),
        cwe_id=item.get("cwe_id", ""),
        cve_id=item.get("cve_id", ""),
        file_path=item.get("file_path") or "",
        start_line=item.get("line"),
        end_line=item.get("line"),
        status="queued",
    )
    db.add(job)
    db.flush()
    _add_event(db, job, "ingested", f"Ingested from {item['source']} (fingerprint {item['external_fingerprint'][:12]}...)")
    return job


def import_sarif(db: Session, sarif_doc: dict, repo_full_name: str | None, base_branch: str) -> tuple[list[RemediationJob], int]:
    normalized = sarif_engine.normalize_sarif(sarif_doc)
    fresh = sarif_engine.dedupe(normalized, _existing_fingerprints(db))
    skipped = len(normalized) - len(fresh)

    jobs = []
    for item in fresh:
        job = _create_job_from_normalized(db, item)
        if repo_full_name:
            job.repo_full_name = repo_full_name
            job.base_branch = base_branch
        jobs.append(job)
    db.commit()
    for job in jobs:
        db.refresh(job)
    return jobs, skipped


def sync_reconx_findings(db: Session) -> list[RemediationJob]:
    existing_finding_ids = {
        fid for (fid,) in db.query(RemediationJob.finding_id).filter(RemediationJob.finding_id.isnot(None)).all()
    }
    jobs = []
    for finding in db.query(SecurityFinding).all():
        if finding.id in existing_finding_ids:
            continue
        item = sarif_engine.from_reconx_finding(finding)
        jobs.append(_create_job_from_normalized(db, item))
    db.commit()
    for job in jobs:
        db.refresh(job)
    return jobs


def triage(db: Session, job: RemediationJob) -> RemediationJob:
    asset = None
    if job.finding_id:
        finding = db.get(SecurityFinding, job.finding_id)
        if finding and finding.asset_id:
            asset = db.get(AIAsset, finding.asset_id)

    score, reasons = compute_priority(job.severity, job.category, job.cwe_id, job.description, asset)
    job.risk_score = score
    job.risk_explanation = json.dumps(reasons)
    job.status = "triaged"
    _add_event(db, job, "triaged", reasons[-1])
    db.commit()
    db.refresh(job)
    return job


def analyze(
    db: Session,
    job: RemediationJob,
    repo_full_name: str | None = None,
    base_branch: str | None = None,
    file_path: str | None = None,
) -> RemediationJob:
    if repo_full_name:
        job.repo_full_name = repo_full_name
    if base_branch:
        job.base_branch = base_branch
    if file_path:
        job.file_path = file_path

    result = code_analyzer.analyze(job.repo_full_name, job.file_path, job.base_branch, job.start_line)
    job.code_context = result["code_context"]
    job.dependency_context = json.dumps(result["dependency_context"])
    job.analysis_note = result["note"]
    job.status = "analyzed"
    _add_event(db, job, "analyzed", result["note"])
    db.commit()
    db.refresh(job)
    return job


def generate_patch(db: Session, job: RemediationJob) -> RemediationJob:
    finding_context = (
        f"Title: {job.title}\nSeverity: {job.severity}\nCategory: {job.category}\n"
        f"CWE: {job.cwe_id or 'n/a'}\nFile: {job.file_path or 'unknown'}\nDescription: {job.description}"
    )
    dependency_context = "\n".join(json.loads(job.dependency_context or "[]"))
    result = ai_generate_patch(finding_context, job.code_context, dependency_context)

    job.ai_provider = result.provider
    job.ai_confidence = result.confidence
    job.diff = result.diff
    job.explanation = result.explanation
    job.suggested_tests = result.suggested_tests
    job.is_fallback = result.is_fallback
    job.status = "patch_generated"
    job.validation_status = "pending"
    job.validation_results = "[]"

    label = "fallback template (no AI patch generated)" if result.is_fallback else f"AI-generated via {result.provider}"
    _add_event(db, job, "patch_generated", f"Patch step completed using {label}; confidence {result.confidence}")
    db.commit()
    db.refresh(job)
    return job


def validate(db: Session, job: RemediationJob) -> RemediationJob:
    original_content = ""
    if job.repo_full_name and job.file_path and github_client.token_configured():
        try:
            file = github_client.get_file(job.repo_full_name, job.file_path, job.base_branch)
            original_content = file["content"] if file else ""
        except github_client.GitHubApiError:
            original_content = ""

    status, results = run_validation(job.diff, original_content, job.file_path, job.suggested_tests)
    job.validation_status = status
    job.validation_results = json.dumps(results)
    job.status = "validated" if status == "passed" else "failed"
    summary = "; ".join(f"{r['check']}: {'OK' if r['passed'] else 'FAIL'}" for r in results)
    _add_event(db, job, "validated", f"Validation {status} — {summary}")
    db.commit()
    db.refresh(job)
    return job


def authorize(db: Session, job: RemediationJob, authorized: bool) -> RemediationJob:
    job.authorized = authorized
    _add_event(db, job, "authorization", f"Repository write access {'granted' if authorized else 'revoked'} by operator")
    db.commit()
    db.refresh(job)
    return job


def create_pr(db: Session, job: RemediationJob) -> RemediationJob:
    """Hard-gated: validation must have passed, a human must have authorized
    the write, and GITHUB_TOKEN must be configured. Never merges; never
    touches the default branch directly (github_client enforces this too).
    """
    if job.validation_status != "passed":
        raise RemediationBlockedError("Cannot create a PR: patch validation has not passed for this job.")
    if not job.authorized:
        raise RemediationBlockedError("Cannot create a PR: repository write access has not been authorized for this job.")
    if not github_client.token_configured():
        raise RemediationBlockedError("Cannot create a PR: GITHUB_TOKEN is not configured on the server.")
    if not job.repo_full_name or not job.file_path:
        raise RemediationBlockedError("Cannot create a PR: no repository/file path is set for this job.")
    if not job.diff.strip():
        raise RemediationBlockedError("Cannot create a PR: no diff was generated for this job.")

    branch = f"{github_client.REMEDIATION_BRANCH_PREFIX}{job.id[:16]}"
    try:
        base_sha = github_client.get_default_branch_sha(job.repo_full_name, job.base_branch)
        file = github_client.get_file(job.repo_full_name, job.file_path, job.base_branch)
        if file is None:
            raise RemediationBlockedError(f"Cannot create a PR: {job.file_path} no longer exists on {job.base_branch}.")

        ok, new_content, detail = apply_patch_in_memory(job.diff, file["content"])
        if not ok:
            raise RemediationBlockedError(f"Cannot create a PR: patch no longer applies cleanly ({detail}).")

        github_client.create_branch(job.repo_full_name, base_sha, branch)
        github_client.commit_file(
            job.repo_full_name,
            branch,
            job.file_path,
            new_content,
            message=f"RECONX remediation: {job.title}",
            sha=file["sha"],
        )

        validation_results = json.loads(job.validation_results or "[]")
        evidence = "\n".join(
            f"- {r['check']}: {'PASS' if r['passed'] else 'FAIL'} — {r['detail']}" for r in validation_results
        )
        patch_source = "fallback template (NOT an AI-generated fix)" if job.is_fallback else job.ai_provider
        body = (
            f"**Automated remediation proposed by RECONX** — review required, not auto-merged.\n\n"
            f"**Finding:** {job.title}\n**Severity:** {job.severity}  **CWE:** {job.cwe_id or 'n/a'}\n\n"
            f"**AI explanation:**\n{job.explanation}\n\n"
            f"**Patch source:** {patch_source} (confidence {job.ai_confidence})\n\n"
            f"**Static validation evidence:**\n{evidence}\n\n"
            f"_This PR was opened by an automated system and has not been merged. "
            f"A human reviewer must review, test, and merge it._"
        )
        pr = github_client.open_pull_request(
            job.repo_full_name, branch, job.base_branch, f"RECONX remediation: {job.title}", body
        )
    except github_client.GitHubApiError as exc:
        _add_event(db, job, "pr_failed", f"GitHub PR creation failed: {exc}")
        db.commit()
        raise RemediationBlockedError(f"GitHub PR creation failed: {exc}") from exc

    job.github_branch = branch
    job.pr_number = pr.get("number")
    job.pr_url = pr.get("html_url", "")
    job.pr_state = pr.get("state", "open")
    job.status = "pr_open"
    _add_event(db, job, "pr_opened", f"Opened PR #{job.pr_number} on branch {branch}: {job.pr_url}")
    db.commit()
    db.refresh(job)
    return job


def verify(db: Session, job: RemediationJob) -> RemediationJob:
    asset = None
    finding = db.get(SecurityFinding, job.finding_id) if job.finding_id else None
    if finding and finding.asset_id:
        asset = db.get(AIAsset, finding.asset_id)

    verified, note = attempt_verify(asset)

    pr_note = ""
    if job.pr_number and job.repo_full_name and github_client.token_configured():
        try:
            pr = github_client.get_pull_request(job.repo_full_name, job.pr_number)
            job.pr_state = pr.get("state", job.pr_state)
            pr_note = f" PR #{job.pr_number} state: {job.pr_state} ({'merged' if pr.get('merged') else 'not merged'})."
        except github_client.GitHubApiError as exc:
            pr_note = f" Could not refresh PR state: {exc}"

    job.verification_status = "verified" if verified else "unresolved"
    job.verification_note = note + pr_note
    if verified:
        job.status = "verified"
        if finding:
            finding.status = "Verified"
    _add_event(db, job, "verification", job.verification_note)
    db.commit()
    db.refresh(job)
    return job


def metrics(db: Session) -> dict:
    jobs = db.query(RemediationJob).all()
    return {
        "total_jobs": len(jobs),
        "jobs_by_status": dict(Counter(j.status for j in jobs)),
        "jobs_by_severity": dict(Counter(j.severity for j in jobs)),
        "patches_generated": sum(1 for j in jobs if j.diff.strip()),
        "fallback_patches": sum(1 for j in jobs if j.is_fallback and j.ai_provider),
        "validations_passed": sum(1 for j in jobs if j.validation_status == "passed"),
        "validations_failed": sum(1 for j in jobs if j.validation_status == "failed"),
        "prs_open": sum(1 for j in jobs if j.status == "pr_open"),
        "prs_total": sum(1 for j in jobs if j.pr_number),
        "verified": sum(1 for j in jobs if j.verification_status == "verified"),
    }
