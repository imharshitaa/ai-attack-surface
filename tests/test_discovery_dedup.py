from backend.models.asset import AIAsset
from backend.models.finding import SecurityFinding
from backend.schemas.scan import ScanRequest
from backend.services.discovery_service import run_scan


def _scan_request():
    return ScanRequest(
        include_docker=False,
        include_http=False,
        include_nmap=False,
        include_kubernetes=False,
        include_cloud_discovery=True,
        include_cloud_logs=True,
    )


def test_repeated_scans_upsert_assets_instead_of_duplicating(db_session):
    first = run_scan(db_session, _scan_request())
    first_asset_count = db_session.query(AIAsset).count()
    assert first.status == "completed"
    assert first_asset_count > 0

    second = run_scan(db_session, _scan_request())
    second_asset_count = db_session.query(AIAsset).count()

    # Same underlying mock inventory -> same stable asset IDs -> no duplicate rows.
    assert second_asset_count == first_asset_count
    assert second.status == "completed"


def test_repeated_scans_increment_scan_count_on_existing_assets(db_session):
    run_scan(db_session, _scan_request())
    asset = db_session.query(AIAsset).first()
    first_scan_count = asset.scan_count

    run_scan(db_session, _scan_request())
    db_session.refresh(asset)

    assert asset.scan_count == first_scan_count + 1


def test_findings_accumulate_without_duplicate_asset_ids(db_session):
    run_scan(db_session, _scan_request())
    run_scan(db_session, _scan_request())

    asset_ids = [row.id for row in db_session.query(AIAsset.id).all()]
    assert len(asset_ids) == len(set(asset_ids))

    findings_count = db_session.query(SecurityFinding).count()
    assert findings_count > 0
