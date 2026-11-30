import datetime as dt

from pydantic import BaseModel, ConfigDict


class AssetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    asset_type: str
    classification: str
    discovery_source: str
    endpoint: str
    status: str
    auth_status: str
    cloud_provider: str
    region: str
    subnet: str
    gpu_enabled: bool
    public_exposure: bool
    is_simulated: bool
    risk_level: str
    risk_score: float
    evidence: str
    first_seen: dt.datetime
    last_seen: dt.datetime
    scan_count: int


class RelationshipRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: str
    evidence: str
    confidence: str


class AssetDetail(AssetRead):
    relationships: list[RelationshipRead] = []
    finding_count: int = 0
