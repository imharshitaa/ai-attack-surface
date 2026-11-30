import datetime as dt

from pydantic import BaseModel, ConfigDict


class RemediationRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    finding_id: str
    recommendation: str
    status: str
    verified: bool
    verified_at: dt.datetime | None
    created_at: dt.datetime


class RemediationStatusUpdate(BaseModel):
    status: str


class RemediationCreate(BaseModel):
    finding_id: str
    recommendation: str | None = None


class VerifyResult(BaseModel):
    remediation: RemediationRead
    note: str
