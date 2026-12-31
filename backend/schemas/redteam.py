import datetime as dt

from pydantic import BaseModel, ConfigDict, Field


class CampaignCreate(BaseModel):
    name: str
    target_url: str = ""
    test_keys: list[str] = Field(default_factory=list)
    authorized: bool = False
    allowlist: list[str] = Field(default_factory=list)
    app_type: str = "llm"
    intensity: str = "standard"
    auth_type: str = "none"
    auth_header_name: str = ""
    notes: str = ""


class RunCampaignRequest(BaseModel):
    auth_value: str = ""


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
    outcome: str
    confidence: str
    finding_id: str | None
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
    app_type: str
    asset_id: str | None
    intensity: str
    auth_type: str
    auth_header_name: str
    notes: str
    cancel_requested: bool
    created_at: dt.datetime
    runs: list[TestRunRead] = []


class TestCaseInfo(BaseModel):
    key: str
    name: str
    category: str
    description: str
    destructive: bool = False
    app_types: list[str] = Field(default_factory=list)
