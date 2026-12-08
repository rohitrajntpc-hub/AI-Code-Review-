import json

import pytest

from app.analyzers.python_security import scan
from app.analyzers.runner import finding, parse, unavailable
from app.core.config import Settings
from app.llm.provider import ProviderError
from app.schemas.review import Fix, SecurityEvidence
from app.services import reviews
from app.services.scoring import score_findings


def completed_python():
    result = unavailable("python")
    for engine in result.analyzers:
        engine.status = "completed"
    return result


def warning(severity="low", category="security", line=1):
    return finding("bandit", "example-rule", category, severity, "Test finding", "Synthetic", line)


@pytest.mark.parametrize("items, expected_security, expected_total", [
    ([], None, 100),
    ([warning()], 98, 100),
    ([warning("critical")], 76, 95),
    ([warning("critical"), warning("medium", "bug"), warning("info", "style")], 76, 94),
    ([warning("high"), warning("high")], 88, 98),
    ([warning("critical", line=line) for line in range(1, 6)], 0, 80),
])
def test_versioned_scores(items, expected_security, expected_total):
    result = score_findings(items, completed_python())
    assert result["subscores"].get("security") == expected_security
    assert result["score"] == expected_total


def test_invalid_diagnostics_and_unassessed_category():
    baseline = unavailable("python")
    baseline.analyzers[0].status = "completed"
    invalid = warning().model_dump() | {"severity": "unknown"}
    result = score_findings([invalid], baseline)
    assert result["scoring"]["invalid_findings"] == 1
    assert "security" not in result["subscores"]
    assert result["score"] == 100
    assert score_findings([], unavailable("python"))["score"] is None


def test_invalid_syntax_never_creates_a_clean_security_baseline():
    baseline = completed_python()
    baseline.syntax_valid = False
    result = score_findings([warning("medium", "bug")], baseline, ai_complete=True)
    assert result["subscores"] == {"bug": 94}
    assert "security" in result["scoring"]["unassessed"]


def test_correlated_security_findings_preserve_distinct_sink_columns():
    static = warning("high").model_copy(update={"column": 2, "security":
                                              SecurityEvidence(status="potential", cwe="CWE-89")})
    flow = static.model_copy(update={"tool": "python-flow", "severity": "medium",
                                    "security": SecurityEvidence(status="traced", cwe="CWE-89")})
    elsewhere = flow.model_copy(update={"column": 18})
    result = score_findings([static, flow, elsewhere], completed_python())
    assert result["scoring"]["duplicates_merged"] == 1
    assert result["subscores"]["security"] == 82
    first = result["findings"][0]
    assert first.tool == "python-flow" and first.severity == "high"
    assert first.corroborated_by == ["bandit"]


@pytest.mark.parametrize("source, secure, code, cwe, severity", [
    ("x = input()\nquery = x\ncursor.execute(query)",
     'cursor.execute("SELECT name FROM records WHERE id = ?", (input(),))', "sql", "CWE-89", "high"),
    ("import subprocess as process\nx = input()\nprocess.run(x, shell=True)",
     'import subprocess\nsubprocess.run(["tool", input()], shell=False)', "shell", "CWE-78", "high"),
    ("from pathlib import Path\nx = request.args.get('name')\nPath(x).read_text()",
     'from pathlib import Path\nPath("owned-sample.txt").read_text()', "path", "CWE-22", "medium"),
    ("import httpx\nx = request.query_params['endpoint']\nhttpx.get(x)",
     'import httpx\nhttpx.get("https://example.invalid", params={"item": input()}, timeout=2)', "ssrf", "CWE-918", "high"),
    ("import pickle\nx = input().encode()\npickle.loads(x)",
     "import json\njson.loads(input())", "deserialize", "CWE-502", "high"),
    ("import re\npattern = input()\nre.search(pattern, 'sample')",
     "import re\nre.search(re.escape(input()), 'sample')", "regex", "CWE-1333", "medium"),
    ("from jinja2 import Template\nsource = input()\nTemplate(source)",
     'from jinja2 import Template\nTemplate("{{ name }}").render(name=input())', "template", "CWE-1336", "high"),
    ("filter_text = input()\nldap_conn.search('directory', filter_text)",
     "ldap_conn.search('directory', '(objectClass=person)')", "ldap", "CWE-90", "high"),
    ("from lxml.etree import XPath\npath = input()\nXPath(path)",
     "from lxml.etree import XPath\nXPath('/items/item')", "xpath", "CWE-643", "high"),
])
def test_defensive_source_to_sink_evidence(source, secure, code, cwe, severity):
    # Source strings are parsed as data. There are no payloads or external targets.
    syntax, items = scan(source)
    assert syntax and len(items) == 1
    item = items[0]
    assert item.rule_id == f"flow-{code}"
    assert item.severity == severity and item.security.cwe == cwe
    assert item.security.impact and item.security.remediation and item.security.preconditions
    assert item.security.steps[0].kind == "source"
    assert item.security.steps[-1].line == item.line_start
    assert scan(secure) == (True, [])


def test_branch_tracks_numeric_and_unvalidated_alternative():
    code = "x = input()\nif flag:\n    query = int(x)\nelse:\n    query = x\ncursor.execute(query)"
    assert scan(code)[1][0].rule_id == "flow-sql"
    assert scan("identifier = int(input())\ncursor.execute(f'SELECT {identifier}')") == (True, [])
    assert scan("return 1") == (False, [])
    assert scan("raise AssertionError('must not run')") == (True, [])
    assert scan("def lookup(int):\n    identifier = int(input())\n    cursor.execute(identifier)")[1]


def test_bandit_credentials_and_hash_explain_context_without_echoing_literal():
    def record(rule, message):
        return {"test_id": rule, "test_name": rule, "issue_severity": "LOW",
                "issue_confidence": "MEDIUM", "issue_text": message, "line_number": 1,
                "line_range": [1]}
    data = {"errors": [], "results": [record("B105", "fake-fixture-value"), record("B324", "Weak hash")]}
    credentials, digest = parse("bandit", json.dumps(data).encode(), b"")
    assert "fake-fixture-value" not in credentials.model_dump_json()
    assert credentials.security.status == "pattern" and credentials.security.cwe == "CWE-798"
    assert digest.security.status == "pattern" and "must be relied on" in digest.security.preconditions


@pytest.mark.parametrize("missing_key, expected", [(True, "not_configured"), (False, "failed")])
def test_ai_unavailable_keeps_static_findings(monkeypatch, missing_key, expected):
    baseline = completed_python()
    baseline.findings = [warning()]
    monkeypatch.setattr(reviews, "static", lambda *args: baseline)

    def provider_failure(*args):
        if missing_key:
            pytest.fail("Missing credentials must not contact the provider")
        raise ProviderError("Provider unavailable")

    monkeypatch.setattr(reviews, "get_result", provider_failure)
    settings = Settings(_env_file=None, llm_provider="openai", llm_model="example",
                        openai_api_key="" if missing_key else "test-configuration-only")
    result = reviews.review_source(settings, "python", "sample.py", "x = 1")
    assert result["ai_coverage"] == expected
    assert result["ai_reviewed_chunks"] == 0
    assert len(result["findings"]) == 1 and result["findings"][0]["source"] == "static_analysis"


def test_patch_rejects_invalid_syntax_and_new_security_findings(monkeypatch):
    original = warning().model_copy(update={
        "suggested_fix": Fix(before="value = 1", after="value = 2", explanation="Synthetic patch"),
    })
    baseline = completed_python()
    baseline.findings = [original]
    for syntax, findings in ((False, []), (True, [warning("high", line=2)])):
        changed = baseline.model_copy(update={"syntax_valid": syntax, "findings": findings})
        monkeypatch.setattr(reviews, "static", lambda *args: changed)
        result = reviews.verify(Settings(_env_file=None), "python", "sample.py",
                                ["value = 1", "print(value)"], baseline, original)
        assert result.status == "rejected"
        assert result.executed_tests is False
