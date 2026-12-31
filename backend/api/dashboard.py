import collections

from fastapi import APIRouter, Depends
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.asset import AIAsset
from backend.models.finding import SecurityFinding
from backend.models.remediation_job import RemediationJob
from backend.models.scan import ScanHistory
from engines.risk.scoring import heuristic_anomaly_flags

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    assets = db.query(AIAsset).all()
    findings = db.query(SecurityFinding).all()

    assets_by_risk = collections.Counter(a.risk_level for a in assets)
    findings_by_severity = collections.Counter(f.severity for f in findings)
    findings_by_status = collections.Counter(f.status for f in findings)
    findings_by_confidence = collections.Counter(f.confidence for f in findings)

    scores_by_type = collections.defaultdict(list)
    for a in assets:
        scores_by_type[a.asset_type].append(a.risk_score)
    anomalies = heuristic_anomaly_flags(scores_by_type)

    recent_scans = db.query(ScanHistory).order_by(desc(ScanHistory.started_at)).limit(5).all()
    top_risk_assets = db.query(AIAsset).order_by(desc(AIAsset.risk_score)).limit(5).all()

    remediation_jobs = db.query(RemediationJob).all()
    remediation_jobs_by_status = collections.Counter(j.status for j in remediation_jobs)

    return {
        "total_assets": len(assets),
        "total_findings": len(findings),
        "simulated_asset_count": sum(1 for a in assets if a.is_simulated),
        "public_exposure_count": sum(1 for a in assets if a.public_exposure),
        "assets_by_risk_level": dict(assets_by_risk),
        "findings_by_severity": dict(findings_by_severity),
        "findings_by_status": dict(findings_by_status),
        "findings_by_confidence": dict(findings_by_confidence),
        "anomaly_flags": anomalies,
        "total_remediation_jobs": len(remediation_jobs),
        "remediation_jobs_by_status": dict(remediation_jobs_by_status),
        "prs_open_count": sum(1 for j in remediation_jobs if j.status == "pr_open"),
        "recent_scans": [
            {
                "id": s.id,
                "scan_type": s.scan_type,
                "status": s.status,
                "assets_found": s.assets_found,
                "findings_found": s.findings_found,
                "started_at": s.started_at,
                "completed_at": s.completed_at,
            }
            for s in recent_scans
        ],
        "top_risk_assets": [
            {
                "id": a.id,
                "name": a.name,
                "asset_type": a.asset_type,
                "risk_level": a.risk_level,
                "risk_score": a.risk_score,
                "is_simulated": a.is_simulated,
            }
            for a in top_risk_assets
        ],
    }
