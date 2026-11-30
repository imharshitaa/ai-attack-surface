import datetime as dt

from pydantic import BaseModel, ConfigDict


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    asset_id: str | None
    title: str
    description: str
    category: str
    severity: str
    risk_score: float
    confidence: str
    evidence: str
    detection_source: str
    threat_id: str | None
    vulnerability_id: str | None
    framework_mapping: str
    remediation_text: str
    attack_path: str
    status: str
    scan_id: str | None
    created_at: dt.datetime
    updated_at: dt.datetime


class FindingStatusUpdate(BaseModel):
    status: str
