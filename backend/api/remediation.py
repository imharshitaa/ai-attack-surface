from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.remediation import Remediation
from backend.schemas.remediation import (
    RemediationCreate,
    RemediationRead,
    RemediationStatusUpdate,
    VerifyResult,
)
from backend.services.remediation_service import (
    REMEDIATION_STATUSES,
    create_remediation,
    update_status,
    verify_remediation,
)

router = APIRouter(prefix="/api/remediation", tags=["remediation"])


@router.get("", response_model=list[RemediationRead])
def list_remediations(db: Session = Depends(get_db), status: str | None = None):
    query = db.query(Remediation)
    if status:
        query = query.filter(Remediation.status == status)
    return query.all()


@router.post("", response_model=RemediationRead)
def create_remediation_endpoint(data: RemediationCreate, db: Session = Depends(get_db)):
    return create_remediation(db, data.finding_id, data.recommendation)


@router.get("/{remediation_id}", response_model=RemediationRead)
def get_remediation(remediation_id: str, db: Session = Depends(get_db)):
    remediation = db.get(Remediation, remediation_id)
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    return remediation


@router.patch("/{remediation_id}", response_model=RemediationRead)
def update_remediation_status(remediation_id: str, update: RemediationStatusUpdate, db: Session = Depends(get_db)):
    remediation = db.get(Remediation, remediation_id)
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    if update.status not in REMEDIATION_STATUSES:
        raise HTTPException(status_code=400, detail=f"status must be one of {REMEDIATION_STATUSES}")
    return update_status(db, remediation, update.status)


@router.post("/{remediation_id}/verify", response_model=VerifyResult)
def verify_remediation_endpoint(remediation_id: str, db: Session = Depends(get_db)):
    remediation = db.get(Remediation, remediation_id)
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    remediation, note = verify_remediation(db, remediation)
    return VerifyResult(remediation=remediation, note=note)
