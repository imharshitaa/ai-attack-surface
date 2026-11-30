import datetime as dt

from pydantic import BaseModel, ConfigDict, Field


class CampaignCreate(BaseModel):
    name: str
    target_url: str = ""
    test_keys: list[str] = Field(default_factory=list)
    authorized: bool = False
    allowlist: list[str] = Field(default_factory=list)


class TestRunRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    campaign_id: str
    test_key: str
    category: str
    status: str
    severity: str
    risk_score: float
    is_simulated: bool
    result_summary: str
    remediation_text: str
    started_at: dt.datetime
    completed_at: dt.datetime | None


class CampaignRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    target_url: str
    scope_config: str
    authorized: bool
    status: str
    created_at: dt.datetime
    runs: list[TestRunRead] = []


class TestCaseInfo(BaseModel):
    key: str
    name: str
    category: str
    description: str
    destructive: bool = False
