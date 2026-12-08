import json
import subprocess
from types import SimpleNamespace

import pytest

from app.analyzers import runner
from app.analyzers.native_security import inspect as inspect_native
from app.analyzers.native_security import scan
from app.analyzers.python_security import inspect as inspect_python
from app.analyzers.runner import arguments, parse, unavailable
from app.schemas.review import EvidenceStep, SecurityEvidence
from app.services.scoring import distinct_findings, score_findings
from app.tests.security_corpus import run_corpus


def test_security_corpus():
    report = run_corpus()
    assert report["variant_cases"] > 50000
    assert report["unique_source_texts"] > 50000
    assert report["repeat_cases"] == 256
    assert report["by_expected_label"] == {
        label: report["variant_cases"] // 2 for label in ("risky", "clean")
    }


@pytest.mark.parametrize(("language", "high", "medium", "low", "raw", "overall"), [
    ("python", 7, 4, 3, 114, 80),
    ("cpp", 7, 3, 0, 102, 80),
    ("java", 6, 6, 0, 108, 50),
])
def test_report_deduction_floor_and_category_denominator(language, high, medium, low, raw, overall):
    baseline = unavailable(language)
    for engine in baseline.analyzers:
        engine.status = "completed"
    severities = ["high"] * high + ["medium"] * medium + ["low"] * low
    findings = [
        runner.finding(baseline.analyzers[-1].tool, "fixture", "security", level, "Finding", "Fixture", line)
        for line, level in enumerate(severities, 1)
    ]
    result = score_findings([*findings, findings[0]], baseline, language=language)
    assert result["scoring"]["penalties"]["security"] == raw
    assert result["subscores"]["security"] == 0
    assert result["score"] == overall
    assert result["scoring"]["duplicates_merged"] == 1
    assert result["security_coverage"]["status"] == "complete_with_findings"
    if language == "java":
        assert set(result["scoring"]["assessed_categories"]) == {"security", "maintainability"}
        assert result["scoring"]["status"] == "scoped"
    baseline.analyzers[-1].status = "failed"
    assert score_findings(findings, baseline, language=language)["scoring"]["status"] == "provisional"


@pytest.mark.parametrize("language", ["python", "c", "cpp", "java", "javascript"])
def test_security_coverage_distinguishes_complete_partial_and_unavailable(language):
    analysis = unavailable(language)
    assert score_findings([], analysis, language=language)["security_coverage"]["status"] == "unavailable"
    assert "security" not in score_findings([], analysis, language=language)["subscores"]
    for engine in analysis.analyzers:
        engine.status = "completed"
    complete = score_findings([], analysis, language=language)
    assert complete["security_coverage"]["status"] == "complete_no_findings"
    assert "security" not in complete["subscores"]
    analysis.engine_limits_hit = [analysis.analyzers[-1].tool]
    assert score_findings([], analysis, language=language)["security_coverage"]["status"] == "incomplete"
    analysis.engine_limits_hit.clear()
    analysis.analyzers[-1].status = "failed"
    assert score_findings([], analysis, language=language)["security_coverage"]["status"] == "incomplete"
    assert "security" not in score_findings([], analysis, language=language)["subscores"]


def test_cppcheck_security_rule_preserves_original_tool_and_line():
    xml = (b'<results><errors><error id="getsCalled" severity="warning" msg="Unsafe input">'
           b'<location line="4" column="2"/></error></errors></results>')
    [item] = parse("cppcheck", b"", xml)
    assert (item.tool, item.rule_id, item.category, item.severity, item.line_start, item.column) == (
        "cppcheck", "getsCalled", "security", "high", 4, 2,
    )
    assert item.security.cwe == "CWE-242"
    assert "--language=c" in arguments("cppcheck", "Review.c")


def test_cppcheck_memory_diagnostics_keep_cwe_and_identifier():
    rules = {"deallocuse": 416, "doubleFree": 415, "nullPointer": 476, "integerOverflow": 190,
             "negativeMemoryAllocationSize": 131, "mismatchAllocDealloc": 762}
    xml = '<results><errors>' + "".join(
        f'<error id="{rule}" severity="error"><location line="{line}"/></error>'
        for line, rule in enumerate(rules, 1)
    ) + "</errors></results>"
    actual = parse("cppcheck", b"", xml.encode())
    assert {item.rule_id: item.security.cwe for item in actual} == {
        key: f"CWE-{value}" for key, value in rules.items()
    }


@pytest.mark.parametrize("language", ["c", "cpp"])
def test_critical_fixture_pairs_keep_distinct_cwes_and_lines(language):
    from app.tests.round5_corpus import build_source, hardening_scenarios
    from app.tests.round5_export import review_expected

    families = {"released_twice", "null_dereference", "signed_limit", "heap_boundary", "heap_read", "secret_stdout"}
    for family in hardening_scenarios(language):
        if family.key not in families:
            continue
        source, line, _, _ = build_source(language, family, True, 7, 64)
        target = review_expected({"family": family.key, "status": "vulnerable", "line_start": line, "line_end": line}, source)
        positive = scan(f"{language}-security", source)
        assert [(item.security.cwe, item.line_start) for item in positive] == [
            (f"CWE-{family.cwe}", target["line_start"])
        ]
        control, *_ = build_source(language, family, False, 7, 64)
        assert not scan(f"{language}-security", control)


def test_cpp_lifetime_facts_do_not_survive_reassignment_or_unknown_reference_calls():
    assert not scan("cpp-security", """
    void review(int* other) {
        int* cells = new int[2];
        cells = other;
        cells[2] = 1;
        int* p = nullptr;
        updatePointer(p);
        int current = *p;
        int* q = new int(1);
        delete q;
        q = nullptr;
        delete q;
        delete q;
    }""")


def test_java_noop_role_condition_does_not_grant_access():
    safe = """class Review {
        String checkAccess(String role) {
            if (role.equals("admin")) { return null; }
            return null;
        }
    }"""
    assert not scan("java-security", safe)
    affected = safe.replace("return null;", 'return "allowed";', 1)
    assert [finding.rule_id for finding in scan("java-security", affected)] == ["JAVA-AUTHORIZATION"]


def test_c_local_dereference_after_release_keeps_related_cppcheck_rule():
    source = 'void f(int *p) {\n    free(p);\n    printf("%d", *p);\n}\n'
    [local] = scan("c-security", source)
    assert local.rule_id == "C-USE-AFTER-FREE" and local.security.status == "potential"
    assert [step.line for step in local.security.steps] == [2, 3]
    message = b'<results><errors><error id="deallocuse"><location line="3"/></error></errors></results>'
    [external] = parse("cppcheck", b"", message)
    [finding] = distinct_findings([external, local])
    assert {finding.rule_id, finding.corroborating_rules[0].split(":")[1]} == {
        "deallocuse", "C-USE-AFTER-FREE",
    }
    assert not scan("c-security", source.replace("printf", "p = malloc(sizeof(int)); printf"))


def test_cpp_bounds_and_reachability_report_separate_facts():
    _, _, ranges = inspect_native("cpp-security", "void f() { }\nint main() { f(); }")
    assert [region["state"] for region in ranges] == ["from_main", "from_main"]
    source = (
        "void helper(int index) {\n"
        "  int arr[5] = {};\n"
        "  if (index >= 0 && index < 50) { arr[index] = 0; }\n"
        "  arr[6] = 0;\n"
        "}\n"
        "int main() { return 0; }\n"
    )
    findings, checks, ranges = inspect_native("cpp-security", source)
    assert "CPP-DIRECT-CALL-REACHABILITY" in checks
    assert [region["state"] for region in ranges] == ["not_seen_from_main", "from_main"]
    assert [(item.line_start, item.security.status) for item in findings] == [(3, "potential"), (4, "traced")]
    assert [step.line for step in findings[1].security.steps] == [2, 4]


def test_cpp_long_guard_accepts_only_a_direct_exit_before_division():
    source = """
    int divide(int divisor) {
        if (divisor == 0) { throw std::runtime_error("Invalid divisor"); }
        std::cout << (100 / divisor) << std::endl;
        return 0;
    }
    """
    assert not scan("cpp-security", source)
    [finding] = scan("cpp-security", source.replace("throw std::runtime_error", "log_issue"))
    assert finding.rule_id == "CPP-DIVIDE" and finding.security.status == "potential"


def test_c_fgets_boundary_and_named_nonzero_divisor():
    source = '''int report(void) {
        char name[16];
        int divisor = 2;
        if (fgets(name, sizeof(name), stdin) == NULL) return 1;
        name[strcspn(name, "\\n")] = 0;
        return 10 / divisor;
    }'''
    assert not scan("c-security", source)
    findings = scan("c-security", source.replace("sizeof(name)", "32").replace("divisor = 2", "divisor = 0"))
    assert {item.rule_id for item in findings} == {"C-BOUNDS", "C-DIVIDE"}


def test_java_chained_receiver_types_and_secure_random():
    source = '''class Example {
        void review(Connection conn, String sql, InputStream input) throws Exception {
            conn.createStatement().executeQuery(sql);
            new ObjectInputStream(input).readObject();
        }
        int resetCode() { return new Random().nextInt(1000); }
    }'''
    assert {item.rule_id for item in scan("java-security", source)} == {
        "JAVA-SQL", "JAVA-DESERIALIZE", "JAVA-RANDOM",
    }
    control = source.replace("createStatement().executeQuery(sql)", 'prepareStatement("SELECT name FROM example").executeQuery()')
    control = control.replace("new ObjectInputStream(input).readObject()", "input.read()").replace("new Random()", "new SecureRandom()")
    assert not scan("java-security", control)


def test_python_canonical_path_guard_and_unguarded_path_sink():
    from app.analyzers.python_security import scan

    source = '''from pathlib import Path
ROOT = Path('/app/data').resolve()
def read(filename):
    target = (ROOT / filename).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError("outside root")
    return target.read_text()
'''
    assert scan(source)[1] == []
    risks = scan(source.replace("raise ValueError", "print"))[1]
    assert [item.rule_id for item in risks] == ["flow-path"]


def test_python_credential_output_channels_and_coverage():
    source = (
        "import logging, sys, warnings\n"
        "from flask import jsonify\n"
        "def record(secret_key, condition):\n"
        "    if condition:\n"
        "        entry = secret_key\n"
        "    else:\n"
        "        entry = 'sample'\n"
        "    logging.warning(f'{entry}')\n"
        "    print(entry)\n"
        "    sys.stderr.write(entry)\n"
        "    warnings.warn(entry)\n"
        "    with open('example.log', 'w') as stream:\n"
        "        stream.writelines([entry])\n"
        "    return jsonify(payload={'value': entry})\n"
    )
    valid, findings, checks = inspect_python(source)
    assert valid and "PY-SENSITIVE-OUTPUT" in checks
    assert [item.line_start for item in findings if item.rule_id == "flow-logging"] == [8, 9, 10, 11, 13, 14]


def test_bandit_literal_dedup_preserves_tool_rule_and_separate_locations():
    _, [local], _ = inspect_python("api_secret = 'sample-credential'\n")
    plugin = runner.finding("bandit", "B105", "security", "low", "Literal diagnostic", "Fixture", 1)
    plugin.security = SecurityEvidence(status="pattern", cwe="CWE-798")
    second = plugin.model_copy(update={"line_start": 2, "line_end": 2})
    merged = distinct_findings([plugin, second, local])
    assert {(item.tool, item.rule_id, item.line_start) for item in merged} == {
        ("python-flow", "flow-credential", 1), ("bandit", "B105", 2),
    }
    assert merged[0].corroborating_rules == ["bandit:B105"]


def test_merge_bandit_query_build_only_when_local_trace_correlates():
    source = "def lookup(value):\n    statement = value\n    return cursor.execute(statement)"
    from app.analyzers.python_security import scan as scan_python

    _, [trace] = scan_python(source)
    trace.security.steps.insert(1, EvidenceStep(line=2, kind="propagation", label="Query construction"))
    bandit = runner.finding("bandit", "B608", "security", "medium", "Possible dynamic query", "Fixture", 2)
    bandit.security = SecurityEvidence(status="potential", cwe="CWE-89")
    [merged] = distinct_findings([bandit, trace])
    assert merged.line_start == 3 and merged.corroborating_rules == ["bandit:B608"]


def test_pmd_processing_error_causes_failed_normalization():
    with pytest.raises(ValueError, match="could not analyze"):
        parse("pmd", json.dumps({"processingErrors": [{"filename": "Review.java"}]}).encode(), b"")


@pytest.mark.parametrize("text", ["class Demo {", 'void f(){ puts("unterminated); }', "/* unclosed"])
def test_native_scanner_rejects_unbalanced_source(text):
    with pytest.raises(ValueError):
        scan("cpp-security", text)


def test_literals_and_bounds_guards_reduce_false_positives():
    source = """
    void demo(int index, char* value) {
        char output[8];
        strcpy(output, "sample");
        printf("%s", value);
        if (index >= 0 && index < 8) { output[index] = 'x'; }
    }
    """
    assert scan("cpp-security", source) == []
    java = """
    class Demo { void run(Statement stmt, boolean flag, String value) throws Exception {
        String query = "SELECT name FROM sample";
        if (flag) { query = value; }
        stmt.executeQuery(query);
    } }
    """
    assert [item.rule_id for item in scan("java-security", java)] == ["JAVA-SQL"]


def test_native_worker_timeout_never_becomes_clean_coverage(monkeypatch):
    monkeypatch.setattr(runner, "sys", SimpleNamespace(platform="linux", executable="python"))
    monkeypatch.setattr(runner.shutil, "which", lambda name: None)

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired("native analyzer", 12)

    monkeypatch.setattr(runner, "invoke", timeout)
    baseline = runner.analyze("java", "class Demo {}", "Demo.java")
    assert [tool.status for tool in baseline.analyzers] == ["unavailable", "failed"]
    assert score_findings([], baseline, language="java")["security_coverage"]["status"] == "incomplete"
