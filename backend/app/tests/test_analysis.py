import json
import time
from pathlib import Path

import httpx
import pytest

from app.analyzers.runner import TOOLS, finding, parse, unavailable
from app.core.config import Settings
from app.llm import provider
from app.schemas.review import AiResult
from app.services import reviews

SAMPLES = Path(__file__).resolve().parents[3] / "samples"
CODE = "def answer():\n    temp = 1\n    return 42"


@pytest.mark.parametrize(("tool", "payload", "rule"), [
    ("ruff", [{"code": "F841", "message": "Unused local variable", "location": {"row": 2},
               "end_location": {"row": 2}}], "F841"),
    ("bandit", {"errors": [], "results": [{"test_id": "B311", "test_name": "random",
                 "issue_severity": "LOW", "issue_text": "Use for non-security tasks",
                 "line_number": 3, "line_range": [3, 4]}]}, "B311"),
    ("eslint", [{"messages": [{"ruleId": "no-unused-vars", "message": "Unused variable",
                 "severity": 1, "line": 2}]}], "no-unused-vars"),
    ("pmd", {"files": [{"violations": [{"rule": "UnusedPrivateField", "ruleset": "Best Practices",
               "priority": 3, "description": "Unused field", "beginline": 2}]}]}, "UnusedPrivateField"),
    ("cppcheck", '<results><errors><error id="unusedVariable" severity="style" msg="Unused">'
                 '<location line="2"/></error></errors></results>', "unusedVariable"),
])
def test_analyzer_normalization(tool, payload, rule):
    output = json.dumps(payload).encode()
    errors = payload.encode() if tool == "cppcheck" else b""
    result = parse(tool, output, errors)
    assert len(result) == 1
    assert result[0].tool == tool
    assert result[0].rule_id == rule
    assert result[0].source == "static_analysis"


def test_mocked_llm_deduplication_ranges_rescan_and_score(monkeypatch):
    mocked = AiResult.model_validate_json((SAMPLES / "fixtures/ai-review.json").read_text())
    monkeypatch.setattr(reviews, "get_result", lambda *args: mocked)

    def analyze(settings, language, code, filename):
        analysis = unavailable(language)
        analysis.analyzers[0].status = "completed"
        if "temp = 1" in code:
            analysis.findings = parse("ruff", json.dumps([{"code": "F841",
                "message": "Unused local variable", "location": {"row": 2},
                "end_location": {"row": 2}}]).encode(), b"")
        return analysis

    monkeypatch.setattr(reviews, "static", analyze)
    settings = Settings(_env_file=None, llm_provider="openai", openai_api_key="test-only",
                        llm_model="test-model")
    result = reviews.review_source(settings, "python", "source.py", CODE)
    assert result["ai_coverage"] == "partial"
    assert any("out-of-range" in note for note in result["notes"])
    assert result["test_framework"] == "pytest"
    assert len(result["findings"]) == 1
    item = result["findings"][0]
    assert item["source"] == "static_analysis"
    assert item["verification"]["status"] == "resolved"
    assert result["subscores"]["style"] == 98


@pytest.mark.parametrize(("provider_name", "host"), [
    ("openai", "api.openai.com"), ("gemini", "generativelanguage.googleapis.com"),
])
def test_structured_provider_http_contract(provider_name, host):
    fixture = (SAMPLES / "fixtures/ai-review.json").read_text()
    settings = Settings(_env_file=None, llm_provider=provider_name, llm_model="test-model",
                        openai_api_key="test-openai", gemini_api_key="test-gemini")

    def respond(request):
        body = json.loads(request.content)
        assert request.url.host == host
        if provider_name == "openai":
            assert request.headers["Authorization"] == "Bearer test-openai"
            assert body["store"] is False and body["text"]["format"]["strict"]
            return httpx.Response(200, json={"status": "completed", "output": [
                {"type": "message", "content": [{"type": "output_text", "text": fixture}]}]})
        assert request.headers["x-goog-api-key"] == "test-gemini"
        assert body["generationConfig"]["responseJsonSchema"]["type"] == "object"
        return httpx.Response(200, json={"candidates": [{"finishReason": "STOP",
                              "content": {"parts": [{"text": fixture}]}}]})

    with httpx.Client(transport=httpx.MockTransport(respond)) as client:
        assert AiResult.model_validate_json(provider.request_result(client, settings, "source"))


def test_validation_repair_is_bounded(monkeypatch):
    attempts = []
    fixture = (SAMPLES / "fixtures/ai-review.json").read_text()

    def fail_then_repair(client, settings, prompt, deadline):
        attempts.append(prompt)
        return fixture if len(attempts) == 2 else "{}"

    monkeypatch.setattr(provider, "request_result", fail_then_repair)
    settings = Settings(_env_file=None, llm_provider="gemini", llm_model="test-model",
                        gemini_api_key="test-key")
    assert provider.get_result(settings, "python", "pytest", 1, CODE).tests
    assert len(attempts) == 2 and "Repair the response" in attempts[1]


def test_expired_ai_budget_skips_network(monkeypatch):
    def reject_request(*args, **kwargs):
        pytest.fail("Expired budget should prevent the request")

    settings = Settings(_env_file=None, llm_provider="openai", llm_model="test-model",
                        openai_api_key="test-only")
    with httpx.Client(transport=httpx.MockTransport(reject_request)) as client, pytest.raises(
        provider.ProviderError, match="time limit"
    ):
        provider.get_result(settings, "python", "pytest", 1, CODE, time.monotonic() - 1, client)


def test_fix_verifies_occurrence_instead_of_global_rule_count(monkeypatch):
    def warning(line):
        return finding("ruff", "F841", "style", "low", "Unused local variable",
                       "Remove unused local.", line)

    baseline = unavailable("python")
    baseline.analyzers[0].status = "completed"
    target, other = warning(1), warning(3)
    baseline.findings = [target, other]
    target.suggested_fix = AiResult.model_validate_json(
        (SAMPLES / "fixtures/ai-review.json").read_text()
    ).findings[0].suggested_fix.model_copy(update={"before": "x = 1", "after": "x = 2"})
    rescanned = baseline.model_copy(update={"findings": [warning(1)]})
    monkeypatch.setattr(reviews, "static", lambda *args: rescanned)
    settings = Settings(_env_file=None, llm_provider="disabled")
    result = reviews.verify(settings, "python", "example.py", ["x = 1", "", "y = 3"], baseline, target)
    assert result.status == "persists"
    assert result.new_findings == 0


@pytest.mark.parametrize("language", TOOLS)
def test_unknown_analyzer_coverage_has_no_score(language):
    settings = Settings(_env_file=None, llm_provider="disabled", analyzer_url="")
    result = reviews.review_source(settings, language, "source.txt", "placeholder")
    assert result["score"] is None
    assert all(state["status"] == "unavailable" for state in result["analyzers"])


def test_chunks_preserve_offsets_and_skip_oversized_lines(monkeypatch):
    monkeypatch.setattr(reviews, "CHUNK_BYTES", 5)
    assert list(reviews.chunks("a\nb\nlonger\nz")) == [
        (1, 2, "a\nb"), (3, 3, None), (4, 4, "z"),
    ]
