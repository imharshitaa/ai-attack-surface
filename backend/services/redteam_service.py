import datetime as dt
import json
import logging
import threading

from sqlalchemy.orm import Session

from backend.database.session import SessionLocal
from backend.models.asset import AIAsset
from backend.models.finding import SecurityFinding
from backend.models.redteam import Evidence, TestCampaign, TestRun
from backend.models.threat import Threat
from backend.schemas.redteam import CampaignCreate
from backend.services.ids import random_id, stable_id
from engines.ai_testing.executors import run_test
from engines.ai_testing.registry import TEST_CASES, TEST_CASES_BY_KEY

logger = logging.getLogger(__name__)

VULNERABLE_OUTCOMES = {"vulnerable", "requires_review"}


def create_campaign(db: Session, data: CampaignCreate) -> TestCampaign:
    campaign = TestCampaign(
        id=random_id(),
        name=data.name,
        target_url=data.target_url,
        scope_config=json.dumps({"test_keys": data.test_keys, "allowlist": data.allowlist}),
        authorized=data.authorized,
        status="draft",
        app_type=data.app_type,
        intensity=data.intensity,
        auth_type=data.auth_type,
        auth_header_name=data.auth_header_name,
        notes=data.notes,
    )
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return campaign


def link_or_create_asset(db: Session, campaign: TestCampaign) -> AIAsset | None:
    if not campaign.target_url:
        return None
    asset_id = stable_id("security_testing_lab", campaign.name, campaign.target_url)
    asset = db.get(AIAsset, asset_id)
    if asset is None:
        asset = AIAsset(id=asset_id, first_seen=dt.datetime.utcnow())
        db.add(asset)
    asset.name = campaign.name
    asset.asset_type = campaign.app_type
    asset.classification = f"{campaign.app_type}-application"
    asset.discovery_source = "security_testing_lab"
    asset.endpoint = campaign.target_url
    asset.status = "tested"
    asset.public_exposure = True
    asset.is_simulated = False
    asset.last_seen = dt.datetime.utcnow()
    asset.scan_count = (asset.scan_count or 0) + 1
    db.flush()
    campaign.asset_id = asset.id
    return asset


def _resolve_threat_id(db: Session, test_key: str) -> str | None:
    match = (
        db.query(Threat)
        .filter(Threat.test_case_refs.ilike(f'%"{test_key}"%'))
        .first()
    )
    return match.id if match else None


def promote_to_finding(db: Session, run: TestRun, campaign: TestCampaign) -> SecurityFinding | None:
    if run.outcome not in VULNERABLE_OUTCOMES or run.finding_id:
        return None

    test_case = TEST_CASES_BY_KEY.get(run.test_key, {})
    confidence = "confirmed_vulnerability" if run.outcome == "vulnerable" else "suspected_weakness"
    finding = SecurityFinding(
        id=random_id(),
        asset_id=campaign.asset_id,
        title=f"{test_case.get('name', run.test_key)} — {campaign.name}",
        description=run.result_summary,
        category=run.category,
        severity=run.severity,
        risk_score=run.risk_score,
        confidence=confidence,
        evidence=run.result_summary,
        detection_source="ai_testing_lab",
        threat_id=_resolve_threat_id(db, run.test_key),
        remediation_text=run.remediation_text,
        status="Validated",
    )
    db.add(finding)
    db.flush()

    run.finding_id = finding.id
    db.query(Evidence).filter(Evidence.test_run_id == run.id).update({"finding_id": finding.id})

    return finding


def _resolve_test_keys(campaign: TestCampaign, scope: dict) -> list[str]:
    explicit = scope.get("test_keys") or []
    if explicit:
        return explicit
    return [t["key"] for t in TEST_CASES if campaign.app_type in t.get("app_types", [])] or [
        t["key"] for t in TEST_CASES
    ]


def _execute_campaign(db: Session, campaign: TestCampaign, credentials: dict | None = None) -> TestCampaign:
    scope = json.loads(campaign.scope_config or "{}")
    test_keys = _resolve_test_keys(campaign, scope)
    allowlist = scope.get("allowlist") or []

    campaign.status = "running"
    campaign.cancel_requested = False
    db.commit()

    link_or_create_asset(db, campaign)
    db.commit()

    runs: list[TestRun] = []
    for key in test_keys:
        test_case = TEST_CASES_BY_KEY.get(key)
        if test_case is None:
            continue
        run = TestRun(
            id=random_id(),
            campaign_id=campaign.id,
            test_key=key,
            category=test_case["category"],
            status="pending",
            outcome="pending",
            started_at=dt.datetime.utcnow(),
        )
        db.add(run)
        runs.append(run)
    db.commit()

    try:
        for run in runs:
            db.refresh(campaign)
            if campaign.cancel_requested:
                run.status = "cancelled"
                run.outcome = "cancelled"
                run.completed_at = dt.datetime.utcnow()
                db.commit()
                continue

            run.status = "running"
            db.commit()

            test_case = TEST_CASES_BY_KEY[run.test_key]
            outcome = run_test(
                test_case,
                campaign.target_url,
                campaign.authorized,
                allowlist,
                credentials=credentials,
                intensity=campaign.intensity,
            )

            run.status = outcome["status"]
            run.severity = outcome["severity"]
            run.risk_score = outcome["risk_score"]
            run.is_simulated = outcome["is_simulated"]
            run.result_summary = outcome["result_summary"]
            run.remediation_text = outcome["remediation_text"]
            run.outcome = outcome["outcome"]
            run.confidence = outcome["confidence"]
            run.completed_at = dt.datetime.utcnow()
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
            db.flush()

            if not run.is_simulated:
                promote_to_finding(db, run, campaign)

            db.commit()

        campaign.status = "cancelled" if campaign.cancel_requested else "completed"
        db.commit()
    except Exception:
        logger.exception("Campaign %s failed during execution", campaign.id)
        campaign.status = "failed"
        db.commit()

    db.refresh(campaign)
    return campaign


def _execute_campaign_by_id(campaign_id: str, credentials: dict | None) -> None:
    db = SessionLocal()
    try:
        campaign = db.get(TestCampaign, campaign_id)
        if campaign is None:
            return
        _execute_campaign(db, campaign, credentials)
    finally:
        db.close()


def start_campaign_async(campaign_id: str, credentials: dict | None = None) -> None:
    thread = threading.Thread(
        target=_execute_campaign_by_id, args=(campaign_id, credentials), daemon=True
    )
    thread.start()


def cancel_campaign(db: Session, campaign: TestCampaign) -> TestCampaign:
    campaign.cancel_requested = True
    db.commit()
    db.refresh(campaign)
    return campaign


# Kept for direct synchronous callers (and for any existing automation using the
# old entrypoint name) — identical semantics to _execute_campaign.
def run_campaign(db: Session, campaign: TestCampaign, credentials: dict | None = None) -> TestCampaign:
    return _execute_campaign(db, campaign, credentials)
