import datetime as dt

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.finding import FINDING_STATUSES, SecurityFinding
from backend.schemas.finding import FindingRead, FindingStatusUpdate

router = APIRouter(prefix="/api/findings", tags=["findings"])


@router.get("", response_model=list[FindingRead])
def list_findings(
    db: Session = Depends(get_db),
    severity: str | None = None,
    status: str | None = None,
    category: str | None = None,
    confidence: str | None = None,
    asset_id: str | None = None,
):
    query = db.query(SecurityFinding)
    if severity:
        query = query.filter(SecurityFinding.severity == severity)
    if status:
        query = query.filter(SecurityFinding.status == status)
    if category:
        query = query.filter(SecurityFinding.category == category)
    if confidence:
        query = query.filter(SecurityFinding.confidence == confidence)
    if asset_id:
        query = query.filter(SecurityFinding.asset_id == asset_id)
    return query.order_by(desc(SecurityFinding.risk_score)).all()


@router.get("/{finding_id}", response_model=FindingRead)
def get_finding(finding_id: str, db: Session = Depends(get_db)):
    finding = db.get(SecurityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return finding


@router.patch("/{finding_id}", response_model=FindingRead)
def update_finding_status(finding_id: str, update: FindingStatusUpdate, db: Session = Depends(get_db)):
    finding = db.get(SecurityFinding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    if update.status not in FINDING_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {FINDING_STATUSES}")
    finding.status = update.status
    finding.updated_at = dt.datetime.utcnow()
    db.commit()
    db.refresh(finding)
    return finding
