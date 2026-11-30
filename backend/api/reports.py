from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.services.report_service import executive_summary, findings_as_csv

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/export")
def export_findings(db: Session = Depends(get_db), format: str = "json"):
    if format == "csv":
        return PlainTextResponse(findings_as_csv(db), media_type="text/csv")
    from backend.services.report_service import findings_as_rows

    return findings_as_rows(db)


@router.get("/executive-summary")
def get_executive_summary(db: Session = Depends(get_db)):
    return executive_summary(db)
