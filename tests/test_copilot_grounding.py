import os

from intelligence.copilot.provider import RuleBasedProvider, get_provider
from intelligence.copilot.retrieval import retrieve


def test_rule_based_provider_says_no_match_when_context_is_empty():
    provider = RuleBasedProvider()
    answer = provider.answer("what is my risk score", "")
    assert "couldn't find" in answer.lower()


def test_rule_based_provider_only_restates_supplied_context():
    provider = RuleBasedProvider()
    context = "[ASSET] test-asset (TorchServe, AI Inference API) — risk Critical (9.0/10)."
    answer = provider.answer("tell me about test-asset", context)
    assert "test-asset" in answer
    assert "no live LLM configured" in answer
    # Never invents a different asset name than what retrieval actually found.
    assert "invented-asset-name" not in answer


def test_get_provider_falls_back_to_rule_based_without_api_key(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    provider = get_provider()
    assert provider.name == "rule_based"


def test_get_provider_falls_back_gracefully_on_bad_api_key(monkeypatch):
    # Even with a key set, construction failures must fall back, never crash the chat endpoint.
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-real-key")
    provider = get_provider()
    assert provider.name in {"anthropic", "rule_based"}


def test_retrieval_only_returns_sources_traceable_to_real_rows(db_session):
    from backend.models.asset import AIAsset

    asset = AIAsset(
        id="asset-1",
        name="gpu-inference-public-01",
        asset_type="TorchServe",
        classification="AI Inference API",
        discovery_source="http_probe",
        risk_score=9.0,
        risk_level="Critical",
    )
    db_session.add(asset)
    db_session.commit()

    sources, context = retrieve(db_session, "gpu-inference-public-01 risk")
    assert any(s["id"] == "asset-1" for s in sources)
    assert "gpu-inference-public-01" in context


def test_retrieval_returns_empty_when_nothing_matches(db_session):
    sources, context = retrieve(db_session, "nothing-in-the-database-xyz")
    assert sources == []
    assert context == ""
