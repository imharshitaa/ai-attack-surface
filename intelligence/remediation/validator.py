"""Static patch validation — applicability, syntax, security policy, tests.

Every check here is pure and read-only: it parses text and reasons about it.
Nothing is ever executed, applied to disk, or shelled out — "applying" a
patch means reconstructing the resulting text in memory for inspection only.
Suggested tests are checked for presence/syntax but are NEVER run, per the
platform's "never execute arbitrary LLM-generated commands" requirement.
"""

import ast
import difflib
import re

HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

SECURITY_DENYLIST = [
    (re.compile(r"\beval\s*\("), "use of eval()"),
    (re.compile(r"\bexec\s*\("), "use of exec()"),
    (re.compile(r"os\.system\s*\("), "use of os.system()"),
    (re.compile(r"subprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True"), "subprocess call with shell=True"),
    (re.compile(r"pickle\.loads?\s*\("), "use of pickle.load(s) on untrusted data"),
    (re.compile(r"yaml\.load\s*\((?!.*SafeLoader)"), "yaml.load() without SafeLoader"),
    (re.compile(r"child_process\.exec\s*\("), "use of Node child_process.exec()"),
    (re.compile(r"new\s+Function\s*\("), "use of the Function() constructor"),
    (re.compile(r"\.innerHTML\s*="), "direct innerHTML assignment (XSS risk)"),
    (re.compile(r"""(?i)(api[_-]?key|password|secret)\s*=\s*['"][^'"]{4,}['"]"""), "hardcoded credential/secret literal"),
]

SYNTAX_CHECKABLE_PY = (".py",)
SYNTAX_CHECKABLE_BRACE = (".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".c", ".cpp", ".cs")


def _parse_hunks(diff: str) -> list[dict]:
    hunks: list[dict] = []
    current: dict | None = None
    for raw_line in diff.splitlines():
        header = HUNK_HEADER_RE.match(raw_line)
        if header:
            current = {"orig_start": int(header.group(1)), "lines": []}
            hunks.append(current)
            continue
        if current is None:
            continue  # file headers (---/+++/diff --git) or preamble text
        if raw_line[:1] in (" ", "-", "+") and not raw_line.startswith(("---", "+++")):
            current["lines"].append((raw_line[0], raw_line[1:]))
    return hunks


def apply_patch_in_memory(diff: str, original_content: str) -> tuple[bool, str, str]:
    """Reconstruct the post-patch file content without writing/executing anything.

    Returns (ok, new_content, detail).
    """
    hunks = _parse_hunks(diff)
    if not hunks:
        return False, original_content, "No parseable diff hunks found."

    lines = original_content.splitlines()
    offset = 0
    problems = []

    for i, hunk in enumerate(hunks):
        before_lines = [text for tag, text in hunk["lines"] if tag in (" ", "-")]
        after_lines = [text for tag, text in hunk["lines"] if tag in (" ", "+")]
        orig_len = len(before_lines)
        index = hunk["orig_start"] - 1 + offset

        if orig_len == 0:
            # Pure insertion — splice after_lines in at the hunk's declared position.
            lines[index:index] = after_lines
            offset += len(after_lines)
            continue

        actual_slice = lines[index : index + orig_len]
        similarity = difflib.SequenceMatcher(None, "\n".join(actual_slice), "\n".join(before_lines)).ratio()
        if similarity < 0.85:
            problems.append(
                f"hunk {i + 1} (around original line {hunk['orig_start']}) does not match the current file "
                f"content closely enough (similarity {similarity:.2f})"
            )
            continue

        lines[index : index + orig_len] = after_lines
        offset += len(after_lines) - orig_len

    new_content = "\n".join(lines)
    if problems:
        return False, new_content, "; ".join(problems)
    return True, new_content, f"All {len(hunks)} hunk(s) applied cleanly against the current file content."


def check_applicability(diff: str, original_content: str) -> tuple[bool, str]:
    if not diff.strip():
        return False, "No diff was generated for this job — nothing to validate."
    if not original_content:
        return False, "No original file content available to check applicability against."
    ok, _new_content, detail = apply_patch_in_memory(diff, original_content)
    return ok, detail


def _added_lines(diff: str) -> list[str]:
    added = []
    for hunk in _parse_hunks(diff):
        added.extend(text for tag, text in hunk["lines"] if tag == "+")
    return added


def check_syntax(diff: str, original_content: str, file_path: str) -> tuple[bool, str]:
    ext = ("." + file_path.rsplit(".", 1)[-1]).lower() if "." in file_path else ""
    ok, new_content, detail = apply_patch_in_memory(diff, original_content)
    if not ok:
        return False, f"Skipped — patch did not apply cleanly ({detail})"

    if ext in SYNTAX_CHECKABLE_PY:
        try:
            ast.parse(new_content)
            return True, "Python syntax is valid after applying the patch."
        except SyntaxError as exc:
            return False, f"Python syntax error after applying the patch: {exc}"

    if ext in SYNTAX_CHECKABLE_BRACE:
        balance = {"(": 0, "[": 0, "{": 0}
        pairs = {")": "(", "]": "[", "}": "{"}
        for ch in new_content:
            if ch in balance:
                balance[ch] += 1
            elif ch in pairs:
                balance[pairs[ch]] -= 1
        if any(v != 0 for v in balance.values()):
            return False, f"Heuristic brace/paren/bracket balance check failed after applying the patch: {balance}"
        return True, "Heuristic brace/paren/bracket balance check passed (not a full parser)."

    return True, f"Syntax check not supported for '{ext or 'unknown'}' files — skipped, not treated as a failure."


def check_security_policy(diff: str) -> tuple[bool, str]:
    added = _added_lines(diff)
    hits = []
    for line in added:
        for pattern, reason in SECURITY_DENYLIST:
            if pattern.search(line):
                hits.append(f"{reason} in added line: {line.strip()[:120]}")
    if hits:
        return False, "; ".join(hits)
    return True, "No denylisted patterns found in the lines the patch adds."


def check_tests(suggested_tests: str, file_path: str) -> tuple[bool, str]:
    if not suggested_tests.strip():
        return False, "No suggested tests were generated for this job."
    ext = ("." + file_path.rsplit(".", 1)[-1]).lower() if "." in file_path else ""
    if ext in SYNTAX_CHECKABLE_PY or (not ext and "def test" in suggested_tests):
        try:
            ast.parse(suggested_tests)
            return True, "Suggested test code is present and parses as valid Python (not executed)."
        except SyntaxError as exc:
            return False, f"Suggested test code has a Python syntax error: {exc}"
    return True, "Suggested test code is present (syntax not checked for this language, never executed)."


def run_all(diff: str, original_content: str, file_path: str, suggested_tests: str) -> tuple[str, list[dict]]:
    results = []

    ok, detail = check_applicability(diff, original_content)
    results.append({"check": "applicability", "passed": ok, "detail": detail})

    ok, detail = check_syntax(diff, original_content, file_path)
    results.append({"check": "syntax", "passed": ok, "detail": detail})

    ok, detail = check_security_policy(diff)
    results.append({"check": "security_policy", "passed": ok, "detail": detail})

    ok, detail = check_tests(suggested_tests, file_path)
    results.append({"check": "tests", "passed": ok, "detail": detail})

    status = "passed" if all(r["passed"] for r in results) else "failed"
    return status, results
