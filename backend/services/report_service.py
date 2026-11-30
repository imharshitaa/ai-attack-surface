import csv
import io

from sqlalchemy.orm import Session

from backend.models.finding import SecurityFinding
from backend.models.redteam import TestCampaign
from backend.models.remediation import Remediation


def findings_as_rows(db: Session) -> list[dict]:
    findings = db.query(SecurityFinding).all()
    rows = []
    for f in findings:
        rows.append(
            {
                "id": f.id,
                "title": f.title,
                "category": f.category,
                "severity": f.severity,
                "confidence": f.confidence,
                "status": f.status,
                "risk_score": f.risk_score,
                "asset_id": f.asset_id or "",
                "asset_name": f.asset.name if f.asset else "",
                "detection_source": f.detection_source,
                "created_at": f.created_at.isoformat(),
            }
        )
    return rows


def findings_as_csv(db: Session) -> str:
    rows = findings_as_rows(db)
    buffer = io.StringIO()
    fieldnames = list(rows[0].keys()) if rows else [
        "id", "title", "category", "severity", "confidence", "status",
        "risk_score", "asset_id", "asset_name", "detection_source", "created_at",
    ]
    writer = csv.DictWriter(buffer, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def executive_summary(db: Session) -> dict:
    findings = db.query(SecurityFinding).all()
    remediations = db.query(Remediation).all()
    campaigns = db.query(TestCampaign).all()

    severity_counts: dict[str, int] = {}
    confidence_counts: dict[str, int] = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        confidence_counts[f.confidence] = confidence_counts.get(f.confidence, 0) + 1

    top_findings = sorted(findings, key=lambda f: f.risk_score, reverse=True)[:10]

    return {
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "confidence_counts": confidence_counts,
        "remediations_open": sum(1 for r in remediations if r.status != "resolved"),
        "remediations_resolved": sum(1 for r in remediations if r.status == "resolved"),
        "redteam_campaigns_run": sum(1 for c in campaigns if c.status == "completed"),
        "top_findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "risk_score": f.risk_score,
                "status": f.status,
            }
            for f in top_findings
        ],
    }
