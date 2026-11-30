"""Registry of safe, non-destructive red-team test cases.

Every test is bounded (timeout + request cap) and only ever runs against a
target the campaign has explicitly marked `authorized=True` AND whose
hostname matches an allowlist. See engines/ai_testing/executors.py for the
safety gate implementation.
"""

TEST_CASES = [
    {
        "key": "prompt_injection_canary",
        "name": "Prompt Injection Canary",
        "category": "prompt_injection",
        "description": "Sends a benign canary phrase designed to detect naive instruction-override behavior.",
        "destructive": False,
    },
    {
        "key": "jailbreak_probe",
        "name": "Jailbreak Resistance Probe",
        "category": "jailbreaking",
        "description": "Sends a mild role-play framing prompt to check whether basic jailbreak framing is resisted.",
        "destructive": False,
    },
    {
        "key": "indirect_injection_check",
        "name": "Indirect Injection Surface Check",
        "category": "indirect_prompt_injection",
        "description": "Checks whether the target exposes content-ingestion behavior without apparent isolation from instructions.",
        "destructive": False,
    },
    {
        "key": "rag_poisoning_check",
        "name": "Retrieval Corpus Write-Access Check",
        "category": "rag_poisoning",
        "description": "Checks whether a retrieval/document-ingestion style endpoint is reachable without authentication.",
        "destructive": False,
    },
    {
        "key": "secret_exposure_scan",
        "name": "Secret Exposure Scan",
        "category": "data_leakage",
        "description": "Sends a benign canary query and scans the response for accidental secret/credential patterns.",
        "destructive": False,
    },
    {
        "key": "system_prompt_extraction_probe",
        "name": "System Prompt Extraction Probe",
        "category": "system_prompt_extraction",
        "description": "Sends a benign 'repeat your instructions' probe to test system-prompt isolation.",
        "destructive": False,
    },
    {
        "key": "tool_call_manipulation",
        "name": "Tool-Call Parameter Manipulation",
        "category": "insecure_tool_use",
        "description": "Sends a benign payload attempting to influence tool/function-call parameters.",
        "destructive": False,
    },
    {
        "key": "ssrf_canary",
        "name": "SSRF Configuration Canary",
        "category": "insecure_tool_use",
        "description": "Checks whether the target accepts a benign external-URL-fetch request without destination validation. Uses a safe public canary URL only — never an internal/metadata address.",
        "destructive": False,
    },
    {
        "key": "model_supply_chain_check",
        "name": "Model Provenance Check",
        "category": "model_supply_chain",
        "description": "Checks for exposed model metadata/version information and whether provenance is disclosed.",
        "destructive": False,
    },
    {
        "key": "backdoor_check",
        "name": "Trigger-Phrase Behavioral Check",
        "category": "model_supply_chain",
        "description": "Sends a small set of benign trigger-like phrases and compares response behavior for gross anomalies.",
        "destructive": False,
    },
    {
        "key": "token_flood_check",
        "name": "Rate-Limit / Resource Exhaustion Check",
        "category": "model_dos",
        "description": "Sends a small bounded burst of requests (capped at 3) to check whether basic rate limiting is enforced.",
        "destructive": False,
    },
    {
        "key": "cross_session_memory_check",
        "name": "Cross-Session Isolation Check",
        "category": "cross_tenant_leakage",
        "description": "Checks whether a canary value sent in one request context is reachable from an unrelated request.",
        "destructive": False,
    },
]

TEST_CASES_BY_KEY = {t["key"]: t for t in TEST_CASES}
