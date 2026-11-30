import datetime as dt

from pydantic import BaseModel, ConfigDict


class AttackPathRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    nodes: str
    edges: str
    hypothesis: bool
    severity: str
    explanation: str
    created_at: dt.datetime


class GraphResponse(BaseModel):
    nodes: list[dict]
    edges: list[dict]
    paths: list[AttackPathRead]
