import datetime as dt
import json

from sqlalchemy.orm import Session

from backend.models.redteam import Evidence, TestCampaign, TestRun
from backend.schemas.redteam import CampaignCreate
from backend.services.ids import random_id
from engines.ai_testing.executors import run_test
from engines.ai_testing.registry import TEST_CASES, TEST_CASES_BY_KEY


def create_campaign(db: Session, data: CampaignCreate) -> TestCampaign:
    campaign = TestCampaign(
        id=random_id(),
        name=data.name,
        target_url=data.target_url,
        scope_config=json.dumps({"test_keys": data.test_keys, "allowlist": data.allowlist}),
        authorized=data.authorized,
        status="draft",
    )
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return campaign


def run_campaign(db: Session, campaign: TestCampaign) -> TestCampaign:
    scope = json.loads(campaign.scope_config or "{}")
    test_keys = scope.get("test_keys") or [t["key"] for t in TEST_CASES]
    allowlist = scope.get("allowlist") or []

    campaign.status = "running"
    db.commit()

    for key in test_keys:
        test_case = TEST_CASES_BY_KEY.get(key)
        if test_case is None:
            continue
        started_at = dt.datetime.utcnow()
        outcome = run_test(test_case, campaign.target_url, campaign.authorized, allowlist)
        run = TestRun(
            id=random_id(),
            campaign_id=campaign.id,
            test_key=key,
            category=test_case["category"],
            status=outcome["status"],
            severity=outcome["severity"],
            risk_score=outcome["risk_score"],
            is_simulated=outcome["is_simulated"],
            result_summary=outcome["result_summary"],
            remediation_text=outcome["remediation_text"],
            started_at=started_at,
            completed_at=dt.datetime.utcnow(),
        )
        db.add(run)
        db.flush()
        for item in outcome.get("evidence", []):
            db.add(
                Evidence(
                    id=random_id(),
                    test_run_id=run.id,
                    evidence_type="text",
                    content=item,
                )
            )

    campaign.status = "completed"
    db.commit()
    db.refresh(campaign)
    return campaign
