"""Runs the discovery engine and persists results as real AIAsset/SecurityFinding rows.

This replaces the old scanner.py -> findings.csv -> Streamlit pipeline with
scanner.py (now engines/discovery/legacy_scanner.py) -> SQLite via SQLAlchemy.
The detection logic itself (service fingerprinting, exposure classification,
attack-path strings) is untouched and imported directly.
"""

import datetime as dt
import json
import logging

from sqlalchemy.orm import Session

from backend.models.asset import AIAsset, AssetRelationship
from backend.models.finding import SecurityFinding
from backend.models.scan import ScanHistory
from backend.models.threat import Threat
from backend.schemas.scan import ScanRequest
from backend.services.ids import random_id, stable_id
from engines.discovery import legacy_scanner as scanner
from engines.exposure.classifier import classify_confidence
from engines.exposure.threat_mapping import threat_key_for_category
from engines.risk.scoring import compute_asset_risk_score, severity_for_score

logger = logging.getLogger(__name__)


def _truthy(value) -> bool:
    return str(value).strip().lower() in {"true", "yes", "1"}


def _upsert_asset(db: Session, finding: dict, asset_cache: dict[str, AIAsset]) -> AIAsset:
    asset_id = stable_id(
        finding.get("discovery_source", ""),
        finding.get("asset_name", ""),
        finding.get("endpoint", ""),
    )
    # db.get() only sees already-flushed rows; within one scan, multiple raw
    # findings (e.g. correlated attack-path findings) can reference the same
    # asset before any flush happens, so an in-memory cache is required too.
    asset = asset_cache.get(asset_id) or db.get(AIAsset, asset_id)
    public_exposure = _truthy(finding.get("public_exposure", ""))
    gpu_enabled = _truthy(finding.get("gpu_enabled", ""))
    unauthenticated = finding.get("exposure_category") in {
        "Unauthenticated AI Interface",
        "Exposed Notebook",
        "AI Runtime Exposure",
        "Inference API Exposure",
        "Vector Database Exposure",
    }
    risk_score = compute_asset_risk_score(
        float(finding.get("risk_score") or 0),
        public_exposure=public_exposure,
        gpu_enabled=gpu_enabled,
        unauthenticated=unauthenticated,
    )
    is_simulated = finding.get("discovery_source") in {
        "mock_cloud_inventory",
        "mock_cloud_telemetry",
        "cloud_correlation_engine",
    }

    if asset is None:
        asset = AIAsset(id=asset_id, first_seen=dt.datetime.utcnow())
        db.add(asset)

    asset.name = finding.get("asset_name", "unknown-asset")
    asset.asset_type = finding.get("detected_service", "Unknown")
    asset.classification = finding.get("service_classification", "Unknown")
    asset.discovery_source = finding.get("discovery_source", "")
    asset.endpoint = finding.get("endpoint", "") or finding.get("image", "")
    asset.status = finding.get("status", "unknown")
    asset.auth_status = "unauthenticated" if unauthenticated else "unknown"
    asset.cloud_provider = finding.get("cloud_provider", "")
    asset.region = finding.get("region", "")
    asset.subnet = finding.get("subnet", "")
    asset.gpu_enabled = gpu_enabled
    asset.public_exposure = public_exposure
    asset.is_simulated = is_simulated
    asset.risk_score = risk_score
    asset.risk_level = severity_for_score(risk_score)
    asset.evidence = finding.get("evidence", "")
    asset.last_seen = dt.datetime.utcnow()
    asset.scan_count = (asset.scan_count or 0) + 1
    asset_cache[asset_id] = asset
    return asset


def _create_finding(db: Session, finding: dict, asset: AIAsset, scan_id: str) -> SecurityFinding:
    finding_id = random_id()
    confidence = classify_confidence(
        finding.get("service_classification", ""),
        finding.get("exposure_category", ""),
        finding.get("http_status", ""),
    )
    category = finding.get("attack_surface_classification", "Unclassified Exposure")
    threat_key = threat_key_for_category(category)
    threat_id = stable_id("threat", threat_key) if threat_key else None
    if threat_id is not None and db.get(Threat, threat_id) is None:
        threat_id = None  # only link if the threat library actually has this entry

    row = SecurityFinding(
        id=finding_id,
        asset_id=asset.id,
        title=f"{finding.get('detected_service', 'Unknown')} — {finding.get('exposure_category', 'Exposure')}",
        description=finding.get("issue", ""),
        category=category,
        severity=asset.risk_level,
        risk_score=asset.risk_score,
        confidence=confidence,
        evidence=finding.get("evidence", ""),
        detection_source=finding.get("discovery_source", ""),
        threat_id=threat_id,
        framework_mapping=json.dumps(
            {
                "mitre_atlas_tactic": finding.get("mitre_atlas_tactic", ""),
                "mitre_atlas_technique": finding.get("mitre_atlas_technique", ""),
            }
        ),
        remediation_text=finding.get("recommendation", ""),
        attack_path=finding.get("attack_path", ""),
        status="Detected",
        scan_id=scan_id,
    )
    db.add(row)
    return row


def _record_correlation_relationships(
    db: Session, asset_findings: list[dict], log_findings: list[dict]
) -> None:
    """Mirrors legacy_scanner.correlate_cloud_attack_paths' own asset_name matching
    to persist the same correlation as a real AssetRelationship row, so the
    Attack Graph has observed edges to work with instead of inventing connectivity.
    """
    logs_by_asset: dict[str, list[dict]] = {}
    for log_finding in log_findings:
        logs_by_asset.setdefault(log_finding.get("asset_name", ""), []).append(log_finding)

    for asset_finding in asset_findings:
        related_logs = logs_by_asset.get(asset_finding.get("asset_name", ""), [])
        source_id = stable_id(
            asset_finding.get("discovery_source", ""),
            asset_finding.get("asset_name", ""),
            asset_finding.get("endpoint", ""),
        )
        for log_finding in related_logs:
            target_id = stable_id(
                log_finding.get("discovery_source", ""),
                log_finding.get("asset_name", ""),
                log_finding.get("endpoint", ""),
            )
            if source_id == target_id:
                continue
            rel_id = stable_id("relationship", source_id, target_id, "outbound_ai_traffic")
            if db.get(AssetRelationship, rel_id) is not None:
                continue
            db.add(
                AssetRelationship(
                    id=rel_id,
                    source_asset_id=source_id,
                    target_asset_id=target_id,
                    relationship_type="outbound_ai_traffic",
                    evidence=(
                        f"Correlated outbound {log_finding.get('ai_provider', '')} traffic "
                        f"from {asset_finding.get('asset_name', '')}"
                    ),
                    confidence="observed",
                )
            )


def run_scan(db: Session, request: ScanRequest) -> ScanHistory:
    scan = ScanHistory(
        id=random_id(),
        scan_type="discovery",
        flags=json.dumps(request.model_dump()),
        started_at=dt.datetime.utcnow(),
        status="running",
    )
    db.add(scan)
    db.flush()

    raw_findings: list[dict] = []

    if request.include_docker:
        raw_findings.extend(scanner.enumerate_docker_containers())
    if request.include_http:
        raw_findings.extend(scanner.fingerprint_http_services())
    if request.include_nmap:
        raw_findings.extend(scanner.scan_network_ports(request.network_target))
    if request.include_kubernetes:
        raw_findings.extend(scanner.enumerate_kubernetes_workloads())

    cloud_asset_findings: list[dict] = []
    cloud_log_findings: list[dict] = []
    if request.include_cloud_discovery:
        cloud_asset_findings = scanner.discover_cloud_ai_assets()
        raw_findings.extend(cloud_asset_findings)
    if request.include_cloud_logs:
        cloud_log_findings = scanner.analyze_cloud_ai_logs()
        raw_findings.extend(cloud_log_findings)
    if cloud_asset_findings and cloud_log_findings:
        raw_findings.extend(scanner.correlate_cloud_attack_paths(cloud_asset_findings, cloud_log_findings))

    assets_seen: set[str] = set()
    asset_cache: dict[str, AIAsset] = {}
    for item in raw_findings:
        asset = _upsert_asset(db, item, asset_cache)
        assets_seen.add(asset.id)
        _create_finding(db, item, asset, scan.id)

    if cloud_asset_findings and cloud_log_findings:
        _record_correlation_relationships(db, cloud_asset_findings, cloud_log_findings)

    scan.completed_at = dt.datetime.utcnow()
    scan.assets_found = len(assets_seen)
    scan.findings_found = len(raw_findings)
    scan.status = "completed"
    db.commit()
    db.refresh(scan)
    logger.info("Scan %s completed: %s assets, %s findings", scan.id, scan.assets_found, scan.findings_found)
    return scan
