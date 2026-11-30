import datetime as dt

from sqlalchemy.orm import Session

from backend.models.asset import AIAsset
from backend.models.finding import SecurityFinding
from backend.models.remediation import Remediation
from backend.services.ids import random_id
from intelligence.remediation.verifier import attempt_verify

REMEDIATION_STATUSES = ["open", "in_progress", "resolved"]


def create_remediation(db: Session, finding_id: str, recommendation: str | None) -> Remediation:
    finding = db.get(SecurityFinding, finding_id)
    text = recommendation or (finding.remediation_text if finding else "") or "Review and remediate this finding."
    remediation = Remediation(id=random_id(), finding_id=finding_id, recommendation=text, status="open")
    db.add(remediation)
    db.commit()
    db.refresh(remediation)
    return remediation


def update_status(db: Session, remediation: Remediation, status: str) -> Remediation:
    remediation.status = status
    db.commit()
    db.refresh(remediation)
    return remediation


def verify_remediation(db: Session, remediation: Remediation) -> tuple[Remediation, str]:
    finding = db.get(SecurityFinding, remediation.finding_id)
    asset = db.get(AIAsset, finding.asset_id) if finding and finding.asset_id else None
    verified, note = attempt_verify(asset)
    remediation.verified = verified
    remediation.verified_at = dt.datetime.utcnow() if verified else None
    if verified:
        remediation.status = "resolved"
        if finding is not None:
            finding.status = "Verified"
    db.commit()
    db.refresh(remediation)
    return remediation, note
