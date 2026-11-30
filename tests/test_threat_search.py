from engines.threat_intelligence.data import CATEGORIES, THREATS, search_threats


def test_all_required_categories_present():
    assert len(CATEGORIES) == 13
    assert len(set(CATEGORIES)) == 13


def test_every_threat_has_a_valid_category():
    for threat in THREATS:
        assert threat["category"] in CATEGORIES


def test_search_by_category_filters_correctly():
    results = search_threats(THREATS, category="prompt_injection")
    assert len(results) > 0
    assert all(t["category"] == "prompt_injection" for t in results)


def test_search_by_query_matches_name_or_description():
    results = search_threats(THREATS, query="jailbreak")
    assert len(results) > 0
    assert any("jailbreak" in t["name"].lower() for t in results)


def test_search_by_framework_matches_owasp_id():
    results = search_threats(THREATS, framework="LLM01")
    assert len(results) > 0
    assert all("llm01" in t.get("owasp_genai_id", "").lower() for t in results)


def test_search_with_no_filters_returns_everything():
    assert search_threats(THREATS) == THREATS


def test_search_with_unmatched_query_returns_empty():
    assert search_threats(THREATS, query="this-will-never-match-anything-xyz") == []
