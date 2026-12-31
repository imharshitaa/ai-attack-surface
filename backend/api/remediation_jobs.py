from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.remediation_job import RemediationJob, RemediationTimelineEvent
from backend.schemas.remediation_job import (
    AnalyzeRequest,
    AuthorizeRequest,
    RemediationJobRead,
    RemediationMetrics,
    RemediationTimelineEventRead,
    SarifImportRequest,
    SarifImportResult,
)
from backend.services import remediation_orchestrator_service as orchestrator

router = APIRouter(prefix="/api/remediation-jobs", tags=["remediation-jobs"])


def _get_job_or_404(db: Session, job_id: str) -> RemediationJob:
    job = db.get(RemediationJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Remediation job not found")
    return job


@router.post("/import/sarif", response_model=SarifImportResult)
def import_sarif_endpoint(data: SarifImportRequest, db: Session = Depends(get_db)):
    jobs, skipped = orchestrator.import_sarif(db, data.sarif, data.repo_full_name, data.base_branch)
    return SarifImportResult(imported=len(jobs), skipped_duplicates=skipped, jobs=jobs)


@router.post("/sync", response_model=list[RemediationJobRead])
def sync_findings_endpoint(db: Session = Depends(get_db)):
    return orchestrator.sync_reconx_findings(db)


@router.get("/metrics", response_model=RemediationMetrics)
def metrics_endpoint(db: Session = Depends(get_db)):
    return orchestrator.metrics(db)


@router.get("", response_model=list[RemediationJobRead])
def list_jobs(db: Session = Depends(get_db), status: str | None = None, severity: str | None = None):
    query = db.query(RemediationJob)
    if status:
        query = query.filter(RemediationJob.status == status)
    if severity:
        query = query.filter(RemediationJob.severity == severity)
    return query.order_by(desc(RemediationJob.risk_score), desc(RemediationJob.created_at)).all()


@router.get("/{job_id}", response_model=RemediationJobRead)
def get_job(job_id: str, db: Session = Depends(get_db)):
    return _get_job_or_404(db, job_id)


@router.get("/{job_id}/timeline", response_model=list[RemediationTimelineEventRead])
def get_job_timeline(job_id: str, db: Session = Depends(get_db)):
    _get_job_or_404(db, job_id)
    return (
        db.query(RemediationTimelineEvent)
        .filter(RemediationTimelineEvent.job_id == job_id)
        .order_by(RemediationTimelineEvent.created_at)
        .all()
    )


@router.post("/{job_id}/triage", response_model=RemediationJobRead)
def triage_job(job_id: str, db: Session = Depends(get_db)):
    return orchestrator.triage(db, _get_job_or_404(db, job_id))


@router.post("/{job_id}/analyze", response_model=RemediationJobRead)
def analyze_job(job_id: str, data: AnalyzeRequest = AnalyzeRequest(), db: Session = Depends(get_db)):
    job = _get_job_or_404(db, job_id)
    return orchestrator.analyze(db, job, data.repo_full_name, data.base_branch, data.file_path)


@router.post("/{job_id}/generate-patch", response_model=RemediationJobRead)
def generate_patch_job(job_id: str, db: Session = Depends(get_db)):
    return orchestrator.generate_patch(db, _get_job_or_404(db, job_id))


@router.post("/{job_id}/validate", response_model=RemediationJobRead)
def validate_job(job_id: str, db: Session = Depends(get_db)):
    return orchestrator.validate(db, _get_job_or_404(db, job_id))


@router.post("/{job_id}/authorize", response_model=RemediationJobRead)
def authorize_job(job_id: str, data: AuthorizeRequest, db: Session = Depends(get_db)):
    return orchestrator.authorize(db, _get_job_or_404(db, job_id), data.authorized)


@router.post("/{job_id}/create-pr", response_model=RemediationJobRead)
def create_pr_job(job_id: str, db: Session = Depends(get_db)):
    job = _get_job_or_404(db, job_id)
    try:
        return orchestrator.create_pr(db, job)
    except orchestrator.RemediationBlockedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/{job_id}/verify", response_model=RemediationJobRead)
def verify_job(job_id: str, db: Session = Depends(get_db)):
    return orchestrator.verify(db, _get_job_or_404(db, job_id))
