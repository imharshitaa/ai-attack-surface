from engines.exposure.classifier import classify_confidence


def test_unauthenticated_interface_is_suspected_weakness_not_confirmed():
    result = classify_confidence("AI Inference API", "Unauthenticated AI Interface")
    assert result == "suspected_weakness"


def test_exposed_notebook_is_suspected_weakness():
    result = classify_confidence("Unknown", "Exposed Notebook")
    assert result == "suspected_weakness"


def test_generic_exposure_defaults_to_observed_not_confirmed():
    result = classify_confidence("Unknown", "Some Other Category")
    assert result == "observed_exposure"


def test_discovery_alone_never_yields_confirmed_vulnerability():
    categories = [
        "Unauthenticated AI Interface",
        "Exposed Notebook",
        "Vector Database Exposure",
        "Authentication Prompt Detected",
        "Anything Else",
    ]
    for category in categories:
        assert classify_confidence("AI Inference API", category) != "confirmed_vulnerability"
