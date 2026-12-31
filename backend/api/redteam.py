from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc
from sqlalchemy.orm import Session

from backend.api.deps import get_db
from backend.models.redteam import TestCampaign
from backend.schemas.redteam import CampaignCreate, CampaignRead, RunCampaignRequest, TestCaseInfo
from backend.services.redteam_service import cancel_campaign, create_campaign, start_campaign_async
from engines.ai_testing.registry import TEST_CASES

router = APIRouter(prefix="/api/redteam", tags=["redteam"])


@router.get("/test-cases", response_model=list[TestCaseInfo])
def list_test_cases():
    return TEST_CASES


@router.get("/campaigns", response_model=list[CampaignRead])
def list_campaigns(db: Session = Depends(get_db)):
    return db.query(TestCampaign).order_by(desc(TestCampaign.created_at)).all()


@router.post("/campaigns", response_model=CampaignRead)
def create_campaign_endpoint(data: CampaignCreate, db: Session = Depends(get_db)):
    return create_campaign(db, data)


@router.get("/campaigns/{campaign_id}", response_model=CampaignRead)
def get_campaign(campaign_id: str, db: Session = Depends(get_db)):
    campaign = db.get(TestCampaign, campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return campaign


@router.post("/campaigns/{campaign_id}/run", response_model=CampaignRead)
def run_campaign_endpoint(
    campaign_id: str, data: RunCampaignRequest | None = None, db: Session = Depends(get_db)
):
    campaign = db.get(TestCampaign, campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")

    credentials = None
    auth_value = (data.auth_value if data else "") or ""
    if campaign.auth_type != "none" and auth_value:
        credentials = {
            "type": campaign.auth_type,
            "header_name": campaign.auth_header_name or "Authorization",
            "value": auth_value,
        }

    campaign.status = "running"
    campaign.cancel_requested = False
    db.commit()
    db.refresh(campaign)

    start_campaign_async(campaign.id, credentials)
    return campaign


@router.post("/campaigns/{campaign_id}/cancel", response_model=CampaignRead)
def cancel_campaign_endpoint(campaign_id: str, db: Session = Depends(get_db)):
    campaign = db.get(TestCampaign, campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return cancel_campaign(db, campaign)
