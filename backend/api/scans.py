from fastapi import APIRouter, Depends
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.scan import ScanHistory
from backend.schemas.scan import ScanRead, ScanRequest
from backend.services.discovery_service import run_scan

router = APIRouter(prefix="/api/scans", tags=["scans"])


@router.post("/run", response_model=ScanRead)
def trigger_scan(request: ScanRequest, db: Session = Depends(get_db)):
    scan = run_scan(db, request)
    return scan


@router.get("", response_model=list[ScanRead])
def list_scans(db: Session = Depends(get_db)):
    return db.query(ScanHistory).order_by(desc(ScanHistory.started_at)).limit(50).all()
