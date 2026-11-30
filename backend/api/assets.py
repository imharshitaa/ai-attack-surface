from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, or_
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.asset import AIAsset, AssetRelationship
from backend.models.finding import SecurityFinding
from backend.schemas.asset import AssetDetail, AssetRead

router = APIRouter(prefix="/api/assets", tags=["assets"])


@router.get("", response_model=list[AssetRead])
def list_assets(
    db: Session = Depends(get_db),
    q: str | None = None,
    risk_level: str | None = None,
    asset_type: str | None = None,
    discovery_source: str | None = None,
):
    query = db.query(AIAsset)
    if q:
        like = f"%{q}%"
        query = query.filter(or_(AIAsset.name.ilike(like), AIAsset.endpoint.ilike(like)))
    if risk_level:
        query = query.filter(AIAsset.risk_level == risk_level)
    if asset_type:
        query = query.filter(AIAsset.asset_type == asset_type)
    if discovery_source:
        query = query.filter(AIAsset.discovery_source == discovery_source)
    return query.order_by(desc(AIAsset.risk_score)).all()


@router.get("/{asset_id}", response_model=AssetDetail)
def get_asset(asset_id: str, db: Session = Depends(get_db)):
    asset = db.get(AIAsset, asset_id)
    if asset is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    relationships = (
        db.query(AssetRelationship)
        .filter(
            or_(
                AssetRelationship.source_asset_id == asset_id,
                AssetRelationship.target_asset_id == asset_id,
            )
        )
        .all()
    )
    finding_count = db.query(SecurityFinding).filter(SecurityFinding.asset_id == asset_id).count()
    detail = AssetDetail.model_validate(asset)
    detail.relationships = relationships
    detail.finding_count = finding_count
    return detail
