"""LLM provider abstraction for the AI Copilot.

The system/grounding prompt is explicit: answer ONLY from the supplied
context block, never invent evidence, vulnerabilities, scan results, or risk
scores, and say so plainly when the context doesn't cover the question.
"""

import os
from abc import ABC, abstractmethod

SYSTEM_PROMPT = (
    "You are the AIvector Security Copilot. You must answer using ONLY the "
    "context block provided below, which was retrieved from the platform's "
    "live asset/finding/threat database. Never invent assets, findings, "
    "vulnerabilities, scan results, CVE/CWE/MITRE ATLAS/OWASP identifiers, or "
    "risk scores that are not present in the context. If the context does not "
    "contain enough information to answer, say so plainly instead of guessing. "
    "Keep answers concise and reference the specific asset/finding/threat names "
    "you used."
)


class LLMProvider(ABC):
    name: str = "base"

    @abstractmethod
    def answer(self, message: str, context: str) -> str: ...


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(self, api_key: str, model: str = "claude-sonnet-5"):
        import anthropic

        self._client = anthropic.Anthropic(api_key=api_key)
        self._model = model

    def answer(self, message: str, context: str) -> str:
        context_block = context or "(No matching records were found in the platform database for this query.)"
        response = self._client.messages.create(
            model=self._model,
            max_tokens=600,
            system=SYSTEM_PROMPT,
            messages=[
                {
                    "role": "user",
                    "content": f"Context:\n{context_block}\n\nQuestion: {message}",
                }
            ],
        )
        return "".join(block.text for block in response.content if block.type == "text").strip()


class RuleBasedProvider(LLMProvider):
    """Deterministic fallback used when no ANTHROPIC_API_KEY is configured.

    Only ever restates what retrieval actually found — never generates new
    claims about security posture.
    """

    name = "rule_based"

    def answer(self, message: str, context: str) -> str:
        if not context:
            return (
                "I couldn't find any matching assets, findings, or threats in the platform "
                "database for that question. Try asking about a specific asset name, finding, "
                "or threat category (e.g. 'prompt injection', 'public exposure', 'Jupyter')."
            )
        lines = context.splitlines()
        summary = "\n".join(lines[:8])
        more = f"\n(+{len(lines) - 8} more matching record(s))" if len(lines) > 8 else ""
        return (
            "Based on the matching records currently stored in the platform:\n\n"
            f"{summary}{more}\n\n"
            "This is a deterministic summary of retrieved records (no live LLM configured) — "
            "set ANTHROPIC_API_KEY for natural-language answers grounded in the same data."
        )


def get_provider() -> LLMProvider:
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            return AnthropicProvider(api_key)
        except Exception:
            return RuleBasedProvider()
    return RuleBasedProvider()
