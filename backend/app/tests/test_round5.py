import sqlite3

from app.tests.round5_corpus import SCENARIOS, build_source
from app.tests.round5_export import review_expected, summarize
from app.tests.round5_runner import match_case, quota_plan, run


def test_generated_ground_truth_and_split_are_fixed_before_scan():
    for language, families in SCENARIOS.items():
        plan = quota_plan(language, 100, 505)
        assert len(plan) == 100
        assert sum(case.split == "evaluation" for case, _, _ in plan) == 20
        assert len({item.key for item in families}) == len(families)
        first, line, digest, strategy = build_source(language, families[0], True, 0)
        repeat = build_source(language, families[0], True, 0)
        assert (first, line, digest, strategy) == repeat
        assert 0 < line <= len(first.splitlines()) and "R5_SITE" not in first
        assert digest != build_source(language, families[0], True, 1)[2]


def test_finding_level_and_case_level_metrics_distinguish_wrong_cwe():
    expected = {"status": "vulnerable", "cwe": "CWE-89", "line_start": 8, "line_end": 8}
    wrong = {"cwe": "CWE-78", "start": 8, "end": 8}
    assert match_case(expected, [wrong]) == {"tp": 0, "fp": 1, "fn": 1, "case": "tp", "matched": None}
    secure = {"status": "secure"}
    assert match_case(secure, [])["case"] == "tn"
    stats = summarize({"case_tn": 1, "case_tp": 1, "finding_fp": 1, "finding_fn": 1})
    assert stats["accuracy"] == 1.0 and stats["f1"] == 0.0


def test_durable_checkpoint_skips_previously_completed_case(tmp_path):
    run(tmp_path, "python", 100, 505, 5)
    with sqlite3.connect(tmp_path / "python.sqlite") as db:
        before = db.execute("SELECT id, sha256, ms FROM cases ORDER BY id").fetchall()
        db.execute("DELETE FROM cases WHERE id=?", (before[-1][0],))
    run(tmp_path, "python", 100, 505, 5)
    with sqlite3.connect(tmp_path / "python.sqlite") as db:
        after = db.execute("SELECT id, sha256, ms FROM cases ORDER BY id").fetchall()
    assert before[:-1] == after[:-1]
    assert before[-1][:2] == after[-1][:2]


def test_heap_boundary_annotation_targets_write_not_cleanup():
    expected = {"family": "heap_boundary", "status": "vulnerable", "line_start": 3, "line_end": 3}
    reviewed = review_expected(expected, "if (cells) {\n    cells[2] = 1;\n    free(cells);\n}")
    assert reviewed["generated_line"] == 3 and reviewed["line_start"] == reviewed["line_end"] == 2


def test_security_context_audit_is_independent_of_analyzer_findings():
    role = {"language": "java", "family": "role", "status": "vulnerable", "line_start": 3}
    assert review_expected(role, 'if (role.equals("admin")) { return null; }')["status"] == "secure"
    network = {"language": "java", "family": "network", "status": "vulnerable", "line_start": 3}
    assert review_expected(network, "destination.openConnection();")["status"] == "ambiguous"
