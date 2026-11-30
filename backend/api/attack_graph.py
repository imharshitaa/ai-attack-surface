from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.schemas.attack_path import GraphResponse
from backend.services.graph_service import get_graph

router = APIRouter(prefix="/api/attack-graph", tags=["attack-graph"])


@router.get("", response_model=GraphResponse)
def get_attack_graph(db: Session = Depends(get_db)):
    return get_graph(db)
