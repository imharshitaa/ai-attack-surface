import datetime as dt

from pydantic import BaseModel, ConfigDict


class RemediationTimelineEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    job_id: str
    event_type: str
    message: str
    created_at: dt.datetime


class RemediationJobRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_id: str | None
    source: str
    external_fingerprint: str

    title: str
    description: str
    category: str
    severity: str
    cwe_id: str
    cve_id: str

    risk_score: float
    risk_explanation: str

    repo_full_name: str
    base_branch: str
    file_path: str
    start_line: int | None
    end_line: int | None

    code_context: str
    dependency_context: str
    analysis_note: str

    ai_provider: str
    ai_confidence: float
    diff: str
    explanation: str
    suggested_tests: str
    is_fallback: bool

    validation_status: str
    validation_results: str

    authorized: bool
    github_branch: str
    pr_number: int | None
    pr_url: str
    pr_state: str

    verification_status: str
    verification_note: str

    status: str
    created_at: dt.datetime
    updated_at: dt.datetime


class SarifImportRequest(BaseModel):
    sarif: dict
    repo_full_name: str | None = None
    base_branch: str = "main"


class SarifImportResult(BaseModel):
    imported: int
    skipped_duplicates: int
    jobs: list[RemediationJobRead]


class AnalyzeRequest(BaseModel):
    repo_full_name: str | None = None
    base_branch: str | None = None
    file_path: str | None = None


class AuthorizeRequest(BaseModel):
    authorized: bool


class RemediationMetrics(BaseModel):
    total_jobs: int
    jobs_by_status: dict[str, int]
    jobs_by_severity: dict[str, int]
    patches_generated: int
    fallback_patches: int
    validations_passed: int
    validations_failed: int
    prs_open: int
    prs_total: int
    verified: int
