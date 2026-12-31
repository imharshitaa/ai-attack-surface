from engines.vulnerability.sarif import dedupe, fingerprint, from_reconx_finding, normalize_sarif

SAMPLE_SARIF = {
    "version": "2.1.0",
    "runs": [
        {
            "tool": {
                "driver": {
                    "name": "ExampleScanner",
                    "rules": [
                        {
                            "id": "python/sql-injection",
                            "name": "SqlInjection",
                            "shortDescription": {"text": "SQL Injection"},
                            "fullDescription": {"text": "User input flows into a raw SQL query."},
                            "properties": {"tags": ["security", "CWE-89"]},
                        }
                    ],
                }
            },
            "results": [
                {
                    "ruleId": "python/sql-injection",
                    "level": "error",
                    "message": {"text": "Unsanitized input used in SQL query."},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": "app/db.py"},
                                "region": {"startLine": 42},
                            }
                        }
                    ],
                }
            ],
        }
    ],
}


def test_normalize_sarif_extracts_core_fields():
    results = normalize_sarif(SAMPLE_SARIF)
    assert len(results) == 1
    item = results[0]
    assert item["source"] == "sarif"
    assert item["title"] == "SQL Injection"
    assert item["severity"] == "High"
    assert item["cwe_id"] == "CWE-89"
    assert item["file_path"] == "app/db.py"
    assert item["line"] == 42
    assert item["external_fingerprint"]


def test_normalize_sarif_handles_empty_runs():
    assert normalize_sarif({"version": "2.1.0", "runs": []}) == []
    assert normalize_sarif({}) == []


def test_fingerprint_is_stable_and_order_independent_of_object_identity():
    fp1 = fingerprint("python/sql-injection", "app/db.py", 42, "Unsanitized input used in SQL query.")
    fp2 = fingerprint("python/sql-injection", "app/db.py", 42, "Unsanitized input used in SQL query.")
    assert fp1 == fp2
    fp3 = fingerprint("python/sql-injection", "app/db.py", 43, "Unsanitized input used in SQL query.")
    assert fp1 != fp3


def test_dedupe_drops_results_matching_existing_fingerprints():
    results = normalize_sarif(SAMPLE_SARIF)
    existing = {results[0]["external_fingerprint"]}
    assert dedupe(results, existing) == []


def test_dedupe_against_reimport_of_the_same_sarif_document():
    first_pass = dedupe(normalize_sarif(SAMPLE_SARIF), set())
    assert len(first_pass) == 1

    seen = {item["external_fingerprint"] for item in first_pass}
    second_pass = dedupe(normalize_sarif(SAMPLE_SARIF), seen)
    assert second_pass == []


def test_dedupe_keeps_distinct_results_within_the_same_batch():
    results = normalize_sarif(SAMPLE_SARIF) + normalize_sarif(SAMPLE_SARIF)
    fresh = dedupe(results, set())
    assert len(fresh) == 1


class _FakeFinding:
    def __init__(self, id, title, description, category, severity):
        self.id = id
        self.title = title
        self.description = description
        self.category = category
        self.severity = severity


def test_from_reconx_finding_normalizes_to_the_same_shape():
    finding = _FakeFinding("finding-1", "Hardcoded API key", "Found in config.py", "Secrets", "Critical")
    item = from_reconx_finding(finding)
    assert item["source"] == "reconx"
    assert item["finding_id"] == "finding-1"
    assert item["title"] == "Hardcoded API key"
    assert item["severity"] == "Critical"
    assert item["external_fingerprint"]
