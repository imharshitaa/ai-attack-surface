from intelligence.remediation.validator import (
    check_applicability,
    check_security_policy,
    check_syntax,
    check_tests,
    run_all,
)

ORIGINAL_PY = (
    "import sqlite3\n"
    "\n"
    "def get_user(user_id):\n"
    '    conn = sqlite3.connect("app.db")\n'
    "    cursor = conn.cursor()\n"
    '    query = "SELECT * FROM users WHERE id = " + user_id\n'
    "    cursor.execute(query)\n"
    "    return cursor.fetchone()"
)

CLEAN_DIFF = (
    "--- a/app/db.py\n"
    "+++ b/app/db.py\n"
    "@@ -6,2 +6,2 @@\n"
    '-    query = "SELECT * FROM users WHERE id = " + user_id\n'
    "-    cursor.execute(query)\n"
    '+    query = "SELECT * FROM users WHERE id = ?"\n'
    "+    cursor.execute(query, (user_id,))\n"
)

INSECURE_DIFF = (
    "--- a/app/db.py\n"
    "+++ b/app/db.py\n"
    "@@ -6,2 +6,2 @@\n"
    '-    query = "SELECT * FROM users WHERE id = " + user_id\n'
    "-    cursor.execute(query)\n"
    '+    query = "SELECT * FROM users WHERE id = " + user_id\n'
    "+    cursor.execute(eval(query))\n"
)

SYNTAX_BREAKING_DIFF = (
    "--- a/app/db.py\n"
    "+++ b/app/db.py\n"
    "@@ -3,1 +3,1 @@\n"
    "-def get_user(user_id):\n"
    "+def get_user(user_id)\n"
)

NON_MATCHING_DIFF = (
    "--- a/app/db.py\n"
    "+++ b/app/db.py\n"
    "@@ -6,2 +6,2 @@\n"
    "-    this_line_does_not_exist_in_the_file()\n"
    "-    neither_does_this_one()\n"
    "+    query = 'parameterized'\n"
    "+    cursor.execute(query, (user_id,))\n"
)

VALID_TESTS = "def test_get_user_is_parameterized():\n    assert True\n"


def test_check_applicability_passes_for_a_matching_diff():
    ok, detail = check_applicability(CLEAN_DIFF, ORIGINAL_PY)
    assert ok is True
    assert "applied cleanly" in detail


def test_check_applicability_fails_when_diff_is_empty():
    ok, detail = check_applicability("", ORIGINAL_PY)
    assert ok is False
    assert "No diff was generated" in detail


def test_check_applicability_fails_when_original_content_missing():
    ok, detail = check_applicability(CLEAN_DIFF, "")
    assert ok is False
    assert "No original file content" in detail


def test_check_applicability_fails_for_a_diff_that_does_not_match_the_file():
    ok, detail = check_applicability(NON_MATCHING_DIFF, ORIGINAL_PY)
    assert ok is False
    assert "does not match" in detail


def test_check_syntax_passes_for_a_clean_patch():
    ok, detail = check_syntax(CLEAN_DIFF, ORIGINAL_PY, "app/db.py")
    assert ok is True
    assert "valid" in detail


def test_check_syntax_fails_for_a_patch_that_introduces_a_syntax_error():
    ok, detail = check_syntax(SYNTAX_BREAKING_DIFF, ORIGINAL_PY, "app/db.py")
    assert ok is False
    assert "syntax error" in detail


def test_check_syntax_is_an_honest_skip_for_unsupported_file_types():
    ok, detail = check_syntax(CLEAN_DIFF, ORIGINAL_PY, "app/db.rb")
    assert ok is True
    assert "not supported" in detail


def test_check_security_policy_passes_for_a_clean_diff():
    ok, detail = check_security_policy(CLEAN_DIFF)
    assert ok is True


def test_check_security_policy_fails_when_a_patch_introduces_eval():
    ok, detail = check_security_policy(INSECURE_DIFF)
    assert ok is False
    assert "eval()" in detail


def test_check_tests_fails_when_no_tests_were_generated():
    ok, detail = check_tests("", "app/db.py")
    assert ok is False
    assert "No suggested tests" in detail


def test_check_tests_fails_for_invalid_python_test_code():
    ok, detail = check_tests("def test_broken(:\n    pass", "app/db.py")
    assert ok is False
    assert "syntax error" in detail


def test_check_tests_passes_for_valid_python_test_code():
    ok, detail = check_tests(VALID_TESTS, "app/db.py")
    assert ok is True


def test_run_all_passes_when_every_check_passes():
    status, results = run_all(CLEAN_DIFF, ORIGINAL_PY, "app/db.py", VALID_TESTS)
    assert status == "passed"
    assert all(r["passed"] for r in results)
    assert {r["check"] for r in results} == {"applicability", "syntax", "security_policy", "tests"}


def test_run_all_fails_overall_when_security_policy_check_fails():
    status, results = run_all(INSECURE_DIFF, ORIGINAL_PY, "app/db.py", VALID_TESTS)
    assert status == "failed"
    by_check = {r["check"]: r["passed"] for r in results}
    assert by_check["security_policy"] is False


def test_run_all_fails_overall_when_tests_are_missing():
    status, results = run_all(CLEAN_DIFF, ORIGINAL_PY, "app/db.py", "")
    assert status == "failed"
    by_check = {r["check"]: r["passed"] for r in results}
    assert by_check["tests"] is False
