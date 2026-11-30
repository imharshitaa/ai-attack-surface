from pydantic import BaseModel, ConfigDict


class ThreatRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    category: str
    description: str
    severity: str
    mitre_atlas_tactic: str
    mitre_atlas_technique: str
    owasp_genai_id: str
    affected_components: str
    mitigations: str
    test_case_refs: str


class VulnerabilityRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    title: str
    description: str
    cve_id: str
    cwe_id: str
    cvss_score: float
    affected_component: str
    source: str
