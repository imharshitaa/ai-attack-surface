import json

from backend.models.threat import Threat
from backend.services.ids import stable_id
from engines.threat_intelligence.data import THREATS


def seed_threats(db):
    """Idempotently upsert the curated threat library into the threats table."""
    for item in THREATS:
        threat_id = stable_id("threat", item["key"])
        threat = db.get(Threat, threat_id)
        if threat is None:
            threat = Threat(id=threat_id)
            db.add(threat)
        threat.name = item["name"]
        threat.category = item["category"]
        threat.description = item["description"]
        threat.severity = item["severity"]
        threat.mitre_atlas_tactic = item["mitre_atlas_tactic"]
        threat.mitre_atlas_technique = item["mitre_atlas_technique"]
        threat.owasp_genai_id = item["owasp_genai_id"]
        threat.affected_components = json.dumps(item["affected_components"])
        threat.mitigations = json.dumps(item["mitigations"])
        threat.test_case_refs = json.dumps(item["test_case_refs"])
    db.commit()
