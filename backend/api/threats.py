from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.threat import Threat
from backend.schemas.threat import ThreatRead
from engines.threat_intelligence.data import CATEGORIES
from engines.threat_intelligence.data import search_threats as _search

router = APIRouter(prefix="/api/threats", tags=["threats"])


@router.get("", response_model=list[ThreatRead])
def list_threats(
    db: Session = Depends(get_db),
    q: str = "",
    category: str = "",
    framework: str = "",
):
    threats = db.query(Threat).all()
    as_dicts = [
        {
            "name": t.name,
            "category": t.category,
            "description": t.description,
            "owasp_genai_id": t.owasp_genai_id,
            "mitre_atlas_tactic": t.mitre_atlas_tactic,
            "mitre_atlas_technique": t.mitre_atlas_technique,
            "_obj": t,
        }
        for t in threats
    ]
    matched = _search(as_dicts, query=q, category=category, framework=framework)
    return [m["_obj"] for m in matched]


@router.get("/categories", response_model=list[str])
def list_categories():
    return CATEGORIES


@router.get("/{threat_id}", response_model=ThreatRead)
def get_threat(threat_id: str, db: Session = Depends(get_db)):
    threat = db.get(Threat, threat_id)
    if threat is None:
        raise HTTPException(status_code=404, detail="Threat not found")
    return threat
