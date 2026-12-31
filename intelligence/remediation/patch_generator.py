"""AI-driven patch generation.

Reuses the same provider-selection pattern as intelligence/copilot/provider.py
(ANTHROPIC_API_KEY, server-side only, never exposed to the frontend) but asks
for a structured response (unified diff + explanation + tests + confidence)
instead of free-form prose. When no provider is configured, falls back to a
clearly-labeled deterministic template that fabricates nothing — it never
claims to be an AI-generated fix.

The resulting diff/test text is only ever stored, displayed, statically
validated, or committed verbatim as file content via the GitHub Contents API
— it is never executed or passed to a shell.
"""

import os
import re
from dataclasses import dataclass

PATCH_SYSTEM_PROMPT = (
    "You are the RECONX remediation patch generator. You are given a security finding, a window of real "
    "source code from the vulnerable file (with line numbers), and dependency manifest context. Respond ONLY "
    "with the following fenced sections, in this exact order, and nothing else:\n"
    "```diff\n<unified diff here, using the real file path and line numbers from the context>\n```\n"
    "```explanation\n<brief explanation of the vulnerability and why this fix addresses it>\n```\n"
    "```tests\n<suggested test code that would exercise the fix>\n```\n"
    "```confidence\n<a single number from 0.0 to 1.0>\n```\n"
    "Only propose changes grounded in the exact code shown in the context. Never invent file paths, APIs, or "
    "dependencies that are not present in the provided context. If the context is insufficient to propose a "
    "safe fix, leave the diff section empty and explain why in the explanation section."
)


@dataclass
class PatchResult:
    diff: str
    explanation: str
    suggested_tests: str
    confidence: float
    provider: str
    is_fallback: bool


def _parse_fenced_sections(text: str) -> dict[str, str]:
    sections: dict[str, str] = {}
    for name in ("diff", "explanation", "tests", "confidence"):
        match = re.search(rf"```{name}\s*\n(.*?)```", text, re.DOTALL)
        sections[name] = match.group(1).strip() if match else ""
    return sections


class AnthropicPatchGenerator:
    name = "anthropic"

    def __init__(self, api_key: str, model: str = "claude-sonnet-5"):
        import anthropic

        self._client = anthropic.Anthropic(api_key=api_key)
        self._model = model

    def generate(self, finding_context: str, code_context: str, dependency_context: str) -> PatchResult:
        user_prompt = (
            f"Finding:\n{finding_context}\n\n"
            f"Vulnerable code (with line numbers):\n{code_context or '(no code context available)'}\n\n"
            f"Dependency context:\n{dependency_context or '(none)'}\n"
        )
        response = self._client.messages.create(
            model=self._model,
            max_tokens=1200,
            system=PATCH_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )
        text = "".join(block.text for block in response.content if block.type == "text").strip()
        sections = _parse_fenced_sections(text)
        try:
            confidence = max(0.0, min(1.0, float(sections.get("confidence") or 0)))
        except ValueError:
            confidence = 0.0
        return PatchResult(
            diff=sections.get("diff", ""),
            explanation=sections.get("explanation", "") or text,
            suggested_tests=sections.get("tests", ""),
            confidence=confidence,
            provider=self.name,
            is_fallback=False,
        )


class RuleBasedPatchFallback:
    """Deterministic fallback used when no ANTHROPIC_API_KEY is configured.

    Never fabricates a diff or claims to be an AI-generated fix — it
    restates the real retrieved context and says plainly that no model ran.
    """

    name = "fallback_template"

    def generate(self, finding_context: str, code_context: str, dependency_context: str) -> PatchResult:
        explanation = (
            "No LLM provider is configured (set ANTHROPIC_API_KEY server-side to enable AI-generated patches). "
            "This is a deterministic placeholder, not a generated fix — no diff was produced.\n\n"
            f"Finding context:\n{finding_context}\n\n"
            + (f"Relevant code:\n{code_context}" if code_context else "No repository context was available for this job.")
        )
        return PatchResult(
            diff="",
            explanation=explanation,
            suggested_tests="",
            confidence=0.0,
            provider=self.name,
            is_fallback=True,
        )


def get_patch_generator():
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if api_key:
        try:
            return AnthropicPatchGenerator(api_key)
        except Exception:
            return RuleBasedPatchFallback()
    return RuleBasedPatchFallback()


def generate_patch(finding_context: str, code_context: str, dependency_context: str) -> PatchResult:
    generator = get_patch_generator()
    return generator.generate(finding_context, code_context, dependency_context)
