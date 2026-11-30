"""Maps discovery attack-surface categories to a related threat library entry.

This is a judgment-call association ("this exposure could plausibly enable
this threat category"), not a claim that the threat has been observed or
confirmed. Categories with no reasonable mapping are left unmapped.
"""

CATEGORY_TO_THREAT_KEY = {
    "AI Runtime Exposure": "ai-infrastructure-exposure",
    "Notebook Exposure": "ai-infrastructure-exposure",
    "AI Application Exposure": "ai-infrastructure-exposure",
    "Model Operations Exposure": "model-supply-chain",
    "AI Chat Interface Exposure": "ai-infrastructure-exposure",
    "Inference API Exposure": "ai-infrastructure-exposure",
    "Vector Database Exposure": "rag-poisoning",
    "AI Provider Communication": "sensitive-data-leakage",
    "AI API Usage Exposure": "sensitive-data-leakage",
    "Correlated Cloud AI Exposure": "cross-tenant-data-leakage",
}


def threat_key_for_category(category: str) -> str | None:
    return CATEGORY_TO_THREAT_KEY.get(category)
