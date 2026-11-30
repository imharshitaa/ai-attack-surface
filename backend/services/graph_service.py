import json

from sqlalchemy.orm import Session

from backend.models.attack_path import AttackPath
from backend.services.ids import stable_id
from engines.attack_graph.correlate import build_nodes_and_edges, find_hypothesis_chains


def get_graph(db: Session) -> dict:
    nodes, edges, assets, relationships = build_nodes_and_edges(db)
    chains = find_hypothesis_chains(assets, relationships)

    paths = []
    for chain in chains:
        path_id = stable_id("attack_path", *chain["node_ids"])
        path = db.get(AttackPath, path_id)
        if path is None:
            path = AttackPath(id=path_id)
            db.add(path)
        path.name = chain["name"]
        path.nodes = json.dumps(chain["node_ids"])
        path.edges = json.dumps(chain["edge_ids"])
        path.hypothesis = True
        path.severity = chain["severity"]
        path.explanation = chain["explanation"]
        paths.append(path)
    db.commit()
    for path in paths:
        db.refresh(path)

    return {"nodes": nodes, "edges": edges, "paths": paths}
