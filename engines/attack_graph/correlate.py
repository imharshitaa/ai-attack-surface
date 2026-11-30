"""Builds a React-Flow-ready graph from real asset/finding/threat/relationship rows.

Attack paths are always marked hypothesis=True: this is a correlation pass over
observed data, not a confirmed exploit chain. It never claims an attacker
actually traversed these hops.
"""

from collections import defaultdict

from backend.models.asset import AIAsset, AssetRelationship
from backend.models.finding import SecurityFinding
from backend.models.threat import Threat


def build_nodes_and_edges(db):
    assets = db.query(AIAsset).all()
    findings = db.query(SecurityFinding).all()
    relationships = db.query(AssetRelationship).all()

    nodes = [
        {
            "id": a.id,
            "type": "asset",
            "label": a.name,
            "asset_type": a.asset_type,
            "risk_level": a.risk_level,
            "risk_score": a.risk_score,
            "public_exposure": a.public_exposure,
            "is_simulated": a.is_simulated,
        }
        for a in assets
    ]

    threat_ids_used = {f.threat_id for f in findings if f.threat_id}
    threats = db.query(Threat).filter(Threat.id.in_(threat_ids_used)).all() if threat_ids_used else []
    for t in threats:
        nodes.append(
            {
                "id": t.id,
                "type": "threat",
                "label": t.name,
                "category": t.category,
                "severity": t.severity,
            }
        )

    edges = [
        {
            "id": r.id,
            "source": r.source_asset_id,
            "target": r.target_asset_id,
            "type": r.relationship_type,
            "label": r.relationship_type.replace("_", " "),
            "confidence": r.confidence,
        }
        for r in relationships
    ]

    asset_to_threats = defaultdict(set)
    for f in findings:
        if f.asset_id and f.threat_id:
            asset_to_threats[f.asset_id].add(f.threat_id)
    for asset_id, threat_ids in asset_to_threats.items():
        for threat_id in threat_ids:
            edges.append(
                {
                    "id": f"exposes::{asset_id}::{threat_id}",
                    "source": asset_id,
                    "target": threat_id,
                    "type": "exposes_threat_surface",
                    "label": "may enable",
                    "confidence": "suspected",
                }
            )

    return nodes, edges, assets, relationships


def find_hypothesis_chains(assets: list[AIAsset], relationships: list[AssetRelationship]) -> list[dict]:
    """Flag plausible (NOT confirmed) multi-hop chains: a public, high-risk asset
    with an observed relationship to another asset. Always a hypothesis for
    human review, never presented as a confirmed exploit chain.
    """
    assets_by_id = {a.id: a for a in assets}
    chains = []
    for rel in relationships:
        source = assets_by_id.get(rel.source_asset_id)
        target = assets_by_id.get(rel.target_asset_id)
        if source is None or target is None or source.id == target.id:
            continue
        if source.public_exposure and source.risk_level in {"Critical", "High"}:
            chains.append(
                {
                    "name": f"{source.name} -> {target.name} via {rel.relationship_type}",
                    "node_ids": [source.id, target.id],
                    "edge_ids": [rel.id],
                    "severity": source.risk_level,
                    "explanation": (
                        f"{source.name} is publicly exposed with {source.risk_level} risk and has an "
                        f"observed '{rel.relationship_type}' relationship to {target.name}. This is a "
                        f"correlation-based hypothesis for human review, not a confirmed exploit chain."
                    ),
                }
            )
    return chains
