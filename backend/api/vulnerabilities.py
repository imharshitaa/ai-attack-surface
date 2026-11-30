from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.vulnerability import Vulnerability
from backend.schemas.threat import VulnerabilityRead

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])


@router.get("", response_model=list[VulnerabilityRead])
def list_vulnerabilities(db: Session = Depends(get_db), source: str | None = None):
    query = db.query(Vulnerability)
    if source:
        query = query.filter(Vulnerability.source == source)
    return query.order_by(desc(Vulnerability.cvss_score)).all()


@router.get("/{vulnerability_id}", response_model=VulnerabilityRead)
def get_vulnerability(vulnerability_id: str, db: Session = Depends(get_db)):
    vuln = db.get(Vulnerability, vulnerability_id)
    if vuln is None:
        raise HTTPException(status_code=404, detail="Vulnerability not found")
    return vuln
