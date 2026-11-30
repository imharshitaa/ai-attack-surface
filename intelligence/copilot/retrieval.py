"""Keyword-based grounded retrieval over real platform data.

No semantic/vector search here by design — this is a transparent, explainable
substring match so every retrieved item can be traced straight back to a
concrete DB row (never a guess or a fabricated citation).
"""

import re

from sqlalchemy import or_

from backend.models.asset import AIAsset
from backend.models.finding import SecurityFinding
from backend.models.threat import Threat

STOPWORDS = {
    "the", "a", "an", "is", "are", "what", "which", "how", "do", "does",
    "any", "of", "in", "on", "for", "to", "and", "or", "my", "our", "show",
    "me", "tell", "about", "there",
}


def _keywords(message: str) -> list[str]:
    tokens = re.findall(r"[a-zA-Z0-9_\-]{3,}", message.lower())
    return [t for t in tokens if t not in STOPWORDS] or [message.strip().lower()]


def retrieve(db, message: str, limit: int = 5) -> tuple[list[dict], str]:
    keywords = _keywords(message)

    asset_filters = [
        or_(AIAsset.name.ilike(f"%{kw}%"), AIAsset.asset_type.ilike(f"%{kw}%"), AIAsset.classification.ilike(f"%{kw}%"))
        for kw in keywords
    ]
    assets = db.query(AIAsset).filter(or_(*asset_filters)).order_by(AIAsset.risk_score.desc()).limit(limit).all()

    finding_filters = [
        or_(SecurityFinding.title.ilike(f"%{kw}%"), SecurityFinding.category.ilike(f"%{kw}%"), SecurityFinding.description.ilike(f"%{kw}%"))
        for kw in keywords
    ]
    findings = (
        db.query(SecurityFinding).filter(or_(*finding_filters)).order_by(SecurityFinding.risk_score.desc()).limit(limit).all()
    )

    threat_filters = [
        or_(Threat.name.ilike(f"%{kw}%"), Threat.category.ilike(f"%{kw}%"), Threat.description.ilike(f"%{kw}%"))
        for kw in keywords
    ]
    threats = db.query(Threat).filter(or_(*threat_filters)).limit(limit).all()

    sources = []
    context_lines = []

    for a in assets:
        sources.append({"type": "asset", "id": a.id, "label": a.name})
        context_lines.append(
            f"[ASSET] {a.name} ({a.asset_type}, {a.classification}) — risk {a.risk_level} "
            f"({a.risk_score}/10), public_exposure={a.public_exposure}, "
            f"is_simulated={a.is_simulated}, discovered via {a.discovery_source}."
        )

    for f in findings:
        sources.append({"type": "finding", "id": f.id, "label": f.title})
        context_lines.append(
            f"[FINDING] {f.title} — severity {f.severity}, confidence {f.confidence}, "
            f"status {f.status}. {f.description}"
        )

    for t in threats:
        sources.append({"type": "threat", "id": t.id, "label": t.name})
        context_lines.append(
            f"[THREAT] {t.name} ({t.category}) — severity {t.severity}, "
            f"OWASP {t.owasp_genai_id}, MITRE ATLAS {t.mitre_atlas_tactic}/{t.mitre_atlas_technique}. "
            f"{t.description}"
        )

    context = "\n".join(context_lines)
    return sources, context
