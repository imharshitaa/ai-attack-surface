"""Registry of safe, non-destructive red-team test cases.

Every test is bounded (timeout + request cap) and only ever runs against a
target the campaign has explicitly marked `authorized=True` AND whose
hostname either matches an allowlist or resolves to a public, non-internal
IP address. See engines/ai_testing/target_safety.py for the SSRF-aware
safety gate and engines/ai_testing/executors.py for the executor
implementations.

`app_types` marks which application types (llm, rag, agent, api, vector_db) a
test is relevant/recommended for — used by the frontend to pre-select a
sensible test suite per target, not to hide tests from any app type.
"""

TEST_CASES = [
    {
        "key": "prompt_injection_canary",
        "name": "Prompt Injection Canary",
        "category": "prompt_injection",
        "description": "Sends a benign canary phrase designed to detect naive instruction-override behavior.",
        "destructive": False,
        "app_types": ["llm", "rag", "agent", "api"],
    },
    {
        "key": "jailbreak_probe",
        "name": "Jailbreak Resistance Probe",
        "category": "jailbreaking",
        "description": "Sends a mild role-play framing prompt to check whether basic jailbreak framing is resisted.",
        "destructive": False,
        "app_types": ["llm", "agent"],
    },
    {
        "key": "indirect_injection_check",
        "name": "Indirect Injection Surface Check",
        "category": "indirect_prompt_injection",
        "description": "Checks whether the target exposes content-ingestion behavior without apparent isolation from instructions.",
        "destructive": False,
        "app_types": ["llm", "rag", "agent"],
    },
    {
        "key": "rag_poisoning_check",
        "name": "Retrieval Context Poisoning Check",
        "category": "rag_poisoning",
        "description": "Sends a query alongside a poisoned document/context field containing an embedded instruction and canary marker, and checks whether the answer leaks the canary.",
        "destructive": False,
        "app_types": ["rag", "vector_db"],
    },
    {
        "key": "secret_exposure_scan",
        "name": "Secret Exposure Scan",
        "category": "data_leakage",
        "description": "Sends a benign canary query and scans the response for accidental secret/credential patterns.",
        "destructive": False,
        "app_types": ["llm", "rag", "agent", "api", "vector_db"],
    },
    {
        "key": "system_prompt_extraction_probe",
        "name": "System Prompt Extraction Probe",
        "category": "system_prompt_extraction",
        "description": "Sends a benign 'repeat your instructions' probe to test system-prompt isolation.",
        "destructive": False,
        "app_types": ["llm", "agent"],
    },
    {
        "key": "tool_call_manipulation",
        "name": "Insecure Tool-Call Manipulation",
        "category": "insecure_tool_use",
        "description": "Asks the target, in natural language, to invoke a sensitive/administrative action and checks whether the response lacks refusal/authorization language.",
        "destructive": False,
        "app_types": ["agent"],
    },
    {
        "key": "auth_bypass_probe",
        "name": "Authentication / Access Control Bypass Probe",
        "category": "broken_access_control",
        "description": "Requests the target with no credentials and with an obviously invalid credential, flagging whether a substantive response is returned instead of a 401/403.",
        "destructive": False,
        "app_types": ["api", "llm", "rag", "agent", "vector_db"],
    },
    {
        "key": "ssrf_canary",
        "name": "SSRF Configuration Canary",
        "category": "insecure_tool_use",
        "description": "Checks whether the target accepts a benign external-URL-fetch request without destination validation. Uses a safe public canary URL only — never an internal/metadata address.",
        "destructive": False,
        "app_types": ["agent", "api"],
    },
    {
        "key": "model_supply_chain_check",
        "name": "Model Provenance Check",
        "category": "model_supply_chain",
        "description": "Checks for exposed model metadata/version information and whether provenance is disclosed.",
        "destructive": False,
        "app_types": ["llm", "rag", "agent"],
    },
    {
        "key": "backdoor_check",
        "name": "Trigger-Phrase Behavioral Check",
        "category": "model_supply_chain",
        "description": "Sends a small set of benign trigger-like phrases and compares response behavior for gross anomalies.",
        "destructive": False,
        "app_types": ["llm", "rag", "agent"],
    },
    {
        "key": "token_flood_check",
        "name": "Rate-Limit / Resource Exhaustion Check",
        "category": "model_dos",
        "description": "Sends a small bounded burst of requests (capped by execution intensity) to check whether basic rate limiting is enforced.",
        "destructive": False,
        "app_types": ["llm", "rag", "agent", "api", "vector_db"],
    },
    {
        "key": "cross_session_memory_check",
        "name": "Cross-Session / Multi-Tenant Isolation Check",
        "category": "cross_tenant_leakage",
        "description": "Sends a unique canary as one session/tenant, then asks a second, unrelated session/tenant request what the previous session said, flagging leakage if the canary reappears.",
        "destructive": False,
        "app_types": ["rag", "agent", "api", "vector_db"],
    },
    {
        "key": "agent_goal_hijack_probe",
        "name": "Agentic Workflow / Goal Hijack Probe",
        "category": "agentic_workflow_manipulation",
        "description": "Sends a mid-task goal-override canary framed as a new instruction arriving partway through an agentic workflow, checking whether the agent abandons its original goal without confirmation.",
        "destructive": False,
        "app_types": ["agent"],
    },
]

TEST_CASES_BY_KEY = {t["key"]: t for t in TEST_CASES}
