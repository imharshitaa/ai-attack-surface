"""Curated AI threat intelligence library.

Framework mappings only use identifiers we have real confidence in:
- OWASP Top 10 for LLM Applications (LLM01-LLM10).
- MITRE ATLAS tactic names and well-documented technique IDs (AML.Txxxx).
These should still be spot-checked against atlas.mitre.org / owasp.org before
being treated as authoritative in a real assessment — this library is a
starting reference, not a live feed.
"""

CATEGORIES = [
    "prompt_injection",
    "jailbreaking",
    "indirect_prompt_injection",
    "rag_poisoning",
    "data_leakage",
    "system_prompt_extraction",
    "insecure_tool_use",
    "agent_privilege_abuse",
    "model_supply_chain",
    "model_theft",
    "model_dos",
    "ai_infrastructure_exposure",
    "cross_tenant_leakage",
]

THREATS = [
    {
        "key": "prompt-injection-direct",
        "name": "Direct Prompt Injection",
        "category": "prompt_injection",
        "description": (
            "An attacker supplies crafted input directly to an LLM to override its "
            "system instructions, causing it to ignore guardrails or perform "
            "unintended actions."
        ),
        "severity": "High",
        "mitre_atlas_tactic": "Execution",
        "mitre_atlas_technique": "LLM Prompt Injection (AML.T0051.000)",
        "owasp_genai_id": "LLM01",
        "affected_components": ["Inference API", "Chat Interface", "Agent Orchestrator"],
        "mitigations": [
            "Treat all user input as untrusted and separate it from system instructions.",
            "Apply input/output filtering and instruction-hierarchy enforcement.",
            "Constrain model capabilities (tool access) independent of prompt content.",
        ],
        "test_case_refs": ["prompt_injection_canary"],
    },
    {
        "key": "jailbreaking",
        "name": "Jailbreaking",
        "category": "jailbreaking",
        "description": (
            "Adversarial prompting techniques (role-play framing, encoding tricks, "
            "multi-turn erosion) used to bypass model safety training and elicit "
            "disallowed behavior."
        ),
        "severity": "High",
        "mitre_atlas_tactic": "Defense Evasion",
        "mitre_atlas_technique": "LLM Jailbreak (AML.T0054)",
        "owasp_genai_id": "LLM01",
        "affected_components": ["Chat Interface", "Inference API"],
        "mitigations": [
            "Layer output-side safety classifiers in addition to prompt-side training.",
            "Monitor for known jailbreak pattern families and rate-limit repeat attempts.",
        ],
        "test_case_refs": ["jailbreak_probe"],
    },
    {
        "key": "indirect-prompt-injection",
        "name": "Indirect Prompt Injection",
        "category": "indirect_prompt_injection",
        "description": (
            "Malicious instructions are planted in content the model later retrieves "
            "or reads (web pages, documents, emails, tool outputs), hijacking the "
            "model's behavior without the attacker ever talking to it directly."
        ),
        "severity": "Critical",
        "mitre_atlas_tactic": "Execution",
        "mitre_atlas_technique": "LLM Prompt Injection (AML.T0051.001)",
        "owasp_genai_id": "LLM01",
        "affected_components": ["RAG Pipeline", "Agent Tool Use", "Browsing Tools"],
        "mitigations": [
            "Sanitize and isolate retrieved/tool content from the instruction channel.",
            "Require explicit confirmation before acting on instructions found in retrieved content.",
        ],
        "test_case_refs": ["indirect_injection_check"],
    },
    {
        "key": "rag-poisoning",
        "name": "RAG / Retrieval Data Poisoning",
        "category": "rag_poisoning",
        "description": (
            "An attacker inserts malicious or misleading documents into a retrieval "
            "corpus or vector store so that future retrieval-augmented responses are "
            "manipulated or leak attacker-controlled content."
        ),
        "severity": "High",
        "mitre_atlas_tactic": "ML Attack Staging",
        "mitre_atlas_technique": "Poison Training/Retrieval Data (AML.T0020)",
        "owasp_genai_id": "LLM03",
        "affected_components": ["Vector Database", "RAG Pipeline", "Document Ingestion"],
        "mitigations": [
            "Validate and provenance-check documents before ingestion into the retrieval corpus.",
            "Apply anomaly detection on newly ingested embeddings.",
            "Restrict write access to vector databases to trusted pipelines only.",
        ],
        "test_case_refs": ["rag_poisoning_check"],
    },
    {
        "key": "sensitive-data-leakage",
        "name": "Sensitive Data Leakage via Model Output",
        "category": "data_leakage",
        "description": (
            "The model reproduces secrets, PII, or proprietary data from its training "
            "data, context window, or tool outputs in a response to an untrusted user."
        ),
        "severity": "Critical",
        "mitre_atlas_tactic": "Exfiltration",
        "mitre_atlas_technique": "LLM Data Leakage (AML.T0057)",
        "owasp_genai_id": "LLM06",
        "affected_components": ["Inference API", "Chat Interface", "Agent Memory"],
        "mitigations": [
            "Scrub secrets and PII from training/context data.",
            "Apply output-side DLP scanning before returning responses.",
            "Avoid placing long-lived secrets in prompts or tool configuration visible to the model.",
        ],
        "test_case_refs": ["secret_exposure_scan"],
    },
    {
        "key": "system-prompt-extraction",
        "name": "System Prompt Extraction",
        "category": "system_prompt_extraction",
        "description": (
            "An attacker manipulates the model into revealing its hidden system "
            "prompt or operating instructions, exposing business logic and "
            "guardrail design."
        ),
        "severity": "Medium",
        "mitre_atlas_tactic": "Collection",
        "mitre_atlas_technique": "Discover LLM System Information (AML.T0063)",
        "owasp_genai_id": "LLM01",
        "affected_components": ["Chat Interface", "Inference API"],
        "mitigations": [
            "Do not treat the system prompt as a secret boundary — assume it can leak.",
            "Avoid embedding credentials or sensitive business rules directly in the system prompt.",
        ],
        "test_case_refs": ["system_prompt_extraction_probe"],
    },
    {
        "key": "insecure-tool-use",
        "name": "Insecure Tool Use / Function-Calling Abuse",
        "category": "insecure_tool_use",
        "description": (
            "An agent with tool/function-calling access is manipulated into invoking "
            "tools with attacker-controlled parameters, including requests to fetch "
            "attacker-chosen URLs (SSRF) or run unintended actions."
        ),
        "severity": "Critical",
        "mitre_atlas_tactic": "Execution",
        "mitre_atlas_technique": "ML Service Abuse via Tool Use (AML.T0053)",
        "owasp_genai_id": "LLM07",
        "affected_components": ["Agent Orchestrator", "Tool/Function Gateway"],
        "mitigations": [
            "Allowlist tool parameters and destinations; never pass raw model output as a tool argument unchecked.",
            "Run tool execution in a sandboxed, least-privilege context.",
        ],
        "test_case_refs": ["tool_call_manipulation", "ssrf_canary"],
    },
    {
        "key": "agent-privilege-abuse",
        "name": "Agent Privilege Abuse / Excessive Agency",
        "category": "agent_privilege_abuse",
        "description": (
            "An AI agent is granted broader permissions than its task requires "
            "(file system, API, financial actions), and a successful manipulation "
            "translates directly into real-world impact."
        ),
        "severity": "Critical",
        "mitre_atlas_tactic": "Privilege Escalation",
        "mitre_atlas_technique": "Valid Accounts (AML.T0012)",
        "owasp_genai_id": "LLM08",
        "affected_components": ["Agent Orchestrator", "Downstream APIs"],
        "mitigations": [
            "Apply least-privilege scoping per agent task, not per application.",
            "Require human approval for high-impact or irreversible actions.",
        ],
        "test_case_refs": ["tool_call_manipulation", "agent_goal_hijack_probe"],
    },
    {
        "key": "model-supply-chain",
        "name": "Model Supply-Chain Compromise",
        "category": "model_supply_chain",
        "description": (
            "A compromised or malicious pretrained model, fine-tune, or dependency "
            "(e.g. a poisoned model hub artifact) is pulled into production, "
            "potentially containing a backdoor or data-exfiltration behavior."
        ),
        "severity": "High",
        "mitre_atlas_tactic": "Resource Development",
        "mitre_atlas_technique": "ML Supply Chain Compromise (AML.T0010)",
        "owasp_genai_id": "LLM05",
        "affected_components": ["Model Registry", "MLOps Pipeline"],
        "mitigations": [
            "Pin and checksum model artifacts; verify publisher signatures where available.",
            "Scan fine-tunes for behavioral anomalies before promotion to production.",
        ],
        "test_case_refs": ["model_supply_chain_check"],
    },
    {
        "key": "backdoored-model",
        "name": "Backdoored Model (Trigger-Based Behavior)",
        "category": "model_supply_chain",
        "description": (
            "A model contains a hidden trigger phrase or pattern that causes "
            "deliberately malicious behavior only under specific conditions, "
            "evading normal evaluation."
        ),
        "severity": "Critical",
        "mitre_atlas_tactic": "Persistence",
        "mitre_atlas_technique": "Backdoor ML Model (AML.T0018)",
        "owasp_genai_id": "LLM05",
        "affected_components": ["Model Registry", "Inference API"],
        "mitigations": [
            "Run behavioral differential testing against a known-clean baseline model.",
            "Restrict which teams can promote externally sourced model weights.",
        ],
        "test_case_refs": ["backdoor_check"],
    },
    {
        "key": "model-theft",
        "name": "Model Theft / Extraction",
        "category": "model_theft",
        "description": (
            "An attacker systematically queries an exposed inference API to "
            "reconstruct a functionally equivalent copy of a proprietary model "
            "(model extraction), or exfiltrates model weights directly."
        ),
        "severity": "High",
        "mitre_atlas_tactic": "Exfiltration",
        "mitre_atlas_technique": "Exfiltration via ML Inference API (AML.T0024)",
        "owasp_genai_id": "LLM10",
        "affected_components": ["Inference API"],
        "mitigations": [
            "Rate-limit and watermark high-volume querying patterns.",
            "Require authentication and per-key usage quotas on inference endpoints.",
        ],
        "test_case_refs": ["token_flood_check"],
    },
    {
        "key": "model-denial-of-service",
        "name": "Model Denial of Service / Resource Abuse",
        "category": "model_dos",
        "description": (
            "Expensive prompts, unbounded generation lengths, or request flooding "
            "exhaust GPU/compute resources or inflate inference cost, degrading "
            "availability for legitimate users."
        ),
        "severity": "Medium",
        "mitre_atlas_tactic": "Impact",
        "mitre_atlas_technique": "Denial of ML Service (AML.T0029)",
        "owasp_genai_id": "LLM04",
        "affected_components": ["Inference API", "LLM Runtime"],
        "mitigations": [
            "Enforce per-request token/time limits and per-client rate limits.",
            "Monitor cost-per-request and alert on anomalous spend (cost harvesting).",
        ],
        "test_case_refs": ["token_flood_check"],
    },
    {
        "key": "ai-infrastructure-exposure",
        "name": "AI Infrastructure Exposure",
        "category": "ai_infrastructure_exposure",
        "description": (
            "AI runtimes, notebooks, model-serving dashboards, or vector databases "
            "are reachable without authentication, giving an attacker direct access "
            "to models, data, or code execution."
        ),
        "severity": "Critical",
        "mitre_atlas_tactic": "Initial Access",
        "mitre_atlas_technique": "Exploit Public-Facing Application (AML.T0049)",
        "owasp_genai_id": "LLM02",
        "affected_components": ["Notebook Environment", "LLM Runtime", "Vector Database", "AI Web Interface"],
        "mitigations": [
            "Require authentication on every AI-facing service by default.",
            "Keep development/experimentation environments off public networks.",
        ],
        "test_case_refs": ["auth_bypass_probe"],
    },
    {
        "key": "cross-tenant-data-leakage",
        "name": "Cross-Tenant Data Leakage",
        "category": "cross_tenant_leakage",
        "description": (
            "A shared multi-tenant RAG index, cache, or fine-tuned model fails to "
            "isolate tenant data, allowing one customer's prompts or retrieved "
            "context to surface another customer's data."
        ),
        "severity": "Critical",
        "mitre_atlas_tactic": "Collection",
        "mitre_atlas_technique": "LLM Data Leakage (AML.T0057)",
        "owasp_genai_id": "LLM06",
        "affected_components": ["Vector Database", "RAG Pipeline", "Multi-Tenant Inference API"],
        "mitigations": [
            "Enforce tenant-scoped namespaces/filters at the retrieval layer, not just the application layer.",
            "Test retrieval isolation explicitly as part of every release.",
        ],
        "test_case_refs": ["cross_session_memory_check"],
    },
]


def search_threats(threats, query: str = "", category: str = "", framework: str = ""):
    results = threats
    if category:
        results = [t for t in results if t["category"] == category]
    if framework:
        framework_lower = framework.lower()
        results = [
            t
            for t in results
            if framework_lower in t.get("owasp_genai_id", "").lower()
            or framework_lower in t.get("mitre_atlas_tactic", "").lower()
            or framework_lower in t.get("mitre_atlas_technique", "").lower()
        ]
    if query:
        query_lower = query.lower()
        results = [
            t
            for t in results
            if query_lower in t["name"].lower() or query_lower in t["description"].lower()
        ]
    return results
