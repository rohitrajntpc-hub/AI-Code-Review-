from collections import Counter

from pydantic import ValidationError

from app.analyzers.adapters import ADAPTERS, RULE_GROUPS
from app.schemas.review import Analysis, Finding

WEIGHTS = {"critical": 24, "high": 12, "medium": 6, "low": 2, "info": 0}
CATEGORIES = ("bug", "security", "performance", "style", "maintainability")
ENGINE_CATEGORIES = {
    "ruff": {"bug", "performance", "style", "maintainability"},
    "bandit": {"security"},
    "python-flow": {"security"},
    "eslint": {"bug", "security", "style"},
    "cppcheck": {"bug", "performance", "style", "maintainability"},
    "pmd": {"maintainability", "security"},
    "cpp-security": {"security"},
    "c-security": {"security"},
    "js-security": {"security"},
    "java-security": {"security"},
}
UNSUPPORTED_CHECKS = {
    "python": ["Framework authentication and authorization policy", "Indirect or custom output channels"],
    "cpp": ["Indirect calls, overload resolution and external callers", "Whole-program memory and alias analysis"],
    "c": ["Indirect calls and preprocessing across translation units", "Whole-program memory and alias analysis"],
    "java": ["Framework identity and authorization policy", "Redirect, DNS and network policy validation"],
    "javascript": ["Cross-module flow and custom framework APIs",
                   "Deployment headers, CORS, egress, redirects and upload storage policy"],
}


def distinct_findings(items):
    """Merge only known matches and preserve separate source locations."""
    unique: dict[tuple, Finding] = {}
    inventory = sorted(items, key=lambda item: (
        item.source != "static_analysis",
        not (item.security and item.security.status == "traced"),
        not (item.security and item.security.steps),
        item.tool in {"bandit", "eslint"},
    ))
    reported_per_line = Counter((item.tool, item.rule_id, item.line_start) for item in inventory)
    for item in inventory:
        cwe = item.security.cwe if item.security else None
        # A precise CWE and sink column can identify an occurrence across engines.
        key = (item.category, cwe, item.line_start, item.column) if cwe and item.column else (
            item.category, item.tool, item.rule_id, item.line_start, item.line_end,
            item.column, " ".join(item.title.casefold().split()),
        )
        winner = unique.get(key)
        if (winner is None and item.tool == "bandit" and cwe
                and reported_per_line[item.tool, item.rule_id, item.line_start] == 1 and item.rule_id in {
            "B105", "B106", "B107", "B301", "B307", "B311", "B506", "B602", "B605", "B608",
        }):
            related = []
            for candidate in unique.values():
                if candidate.tool != "python-flow" or not candidate.security or candidate.security.cwe != cwe:
                    continue
                if item.rule_id == "B608":
                    if any(step.line == item.line_start and step.kind == "propagation"
                           for step in candidate.security.steps):
                        related.append(candidate)
                elif candidate.line_start == item.line_start:
                    related.append(candidate)
            if len(related) == 1:
                winner = related[0]
        if winner is None and item.tool == "eslint" and cwe:
            related = [
                candidate for candidate in unique.values() if candidate.tool == "js-security"
                and candidate.security and candidate.security.cwe == cwe
                and candidate.line_start == item.line_start
            ]
            if len(related) == 1 and reported_per_line[item.tool, item.rule_id, item.line_start] == 1:
                winner = related[0]
        if winner is None and item.rule_id in {
            "deallocuse", "C-USE-AFTER-FREE", "CPP-USE-AFTER-FREE", "zerodiv", "C-DIVIDE", "CPP-DIVIDE",
            "doubleFree", "C-DOUBLE-FREE", "CPP-DOUBLE-FREE", "nullPointer", "C-NULL-POINTER", "CPP-NULL-POINTER",
            "integerOverflow", "C-INTEGER-OVERFLOW", "CPP-INTEGER-OVERFLOW",
        } and cwe:
            known_pair = {"cppcheck", "c-security", "cpp-security"}
            related = [
                candidate for candidate in unique.values()
                if {candidate.tool, item.tool} <= known_pair and candidate.tool != item.tool
                and candidate.security and candidate.security.cwe == cwe and candidate.line_start == item.line_start
            ]
            if len(related) == 1 and reported_per_line[item.tool, item.rule_id, item.line_start] == 1:
                winner = related[0]
        if winner is None:
            unique[key] = item.model_copy(deep=True)
            continue
        if item.tool != winner.tool and item.tool not in winner.corroborated_by:
            winner.corroborated_by.append(item.tool)
        if (item.tool, item.rule_id) != (winner.tool, winner.rule_id):
            tool_rule = f"{item.tool}:{item.rule_id}"
            if tool_rule not in winner.corroborating_rules:
                winner.corroborating_rules.append(tool_rule)
        if item.source == winner.source == "static_analysis" and WEIGHTS[item.severity] > WEIGHTS[winner.severity]:
            winner.severity = item.severity
        if winner.suggested_fix is None and winner.line_end == item.line_end:
            winner.suggested_fix = item.suggested_fix
    return list(unique.values())


def security_coverage(language, baseline, findings):
    expected = ADAPTERS[language].required_security
    states = {item.tool: item.status for item in baseline.analyzers}
    required = {tool: states.get(tool, "unavailable") for tool in expected}
    count = sum(item.category == "security" for item in findings)
    if (baseline.syntax_valid is False or baseline.truncated_findings or baseline.engine_limits_hit
            or "failed" in required.values()):
        status = "incomplete"
    elif all(state == "unavailable" for state in required.values()):
        status = "unavailable"
    elif any(state != "completed" for state in required.values()):
        status = "incomplete"
    else:
        status = "complete_with_findings" if count else "complete_no_findings"
    engines = [{
        "tool": item.tool, "status": item.status, "configured_rules": RULE_GROUPS.get(item.tool, ""),
        "checks_run": item.checks_run, "diagnostic_rules": item.diagnostic_rules,
    } for item in baseline.analyzers]
    return {
        "status": status, "findings": count, "engines": engines,
        "unsupported_checks": ["Cross-file and runtime data flow", *UNSUPPORTED_CHECKS[language]],
        "limitations": (
            "Configured single-file checks cover selected patterns. Runtime reachability, external configuration, "
            "authorization, and cross-file data flow may require manual review."
        ),
    }


def score_findings(items, baseline: Analysis, *, ai_complete=False, language="python"):
    valid = []
    invalid = 0
    for item in items:
        try:
            parsed = Finding.model_validate(item)
            if (parsed.line_end < parsed.line_start or parsed.severity not in WEIGHTS
                    or parsed.category not in CATEGORIES):
                raise ValueError("Invalid finding range, severity or category")
            valid.append(parsed)
        except (ValidationError, ValueError):
            invalid += 1
    findings = distinct_findings(valid)
    covered = set()
    if baseline.syntax_valid is not False:
        covered = set(CATEGORIES) if ai_complete else set().union(*(
            ENGINE_CATEGORIES.get(engine.tool, set()) for engine in baseline.analyzers
            if engine.status == "completed"
        ))
    covered.update(item.category for item in findings)
    penalties = {category: sum(WEIGHTS[item.severity] for item in findings if item.category == category)
                 for category in CATEGORIES if category in covered}
    # A security deduction is evidence. An empty scanner output is not a security grade.
    if penalties.get("security") == 0:
        covered.discard("security")
        del penalties["security"]
    subscores = {category: max(0, 100 - penalty) for category, penalty in penalties.items()}
    coverage = security_coverage(language, baseline, findings)
    return {
        "findings": findings, "subscores": subscores,
        "score": round(sum(subscores.values()) / len(subscores)) if subscores else None,
        "severity_counts": dict(Counter(item.severity for item in findings)),
        "highest_severity": min((item.severity for item in findings),
                                key=list(WEIGHTS).index, default=None),
        "scoring": {
            "version": 3, "penalties": penalties,
            "assessed_categories": list(subscores), "total_categories": len(CATEGORIES),
            "status": (
                "provisional" if coverage["status"] in {"incomplete", "unavailable"}
                else "scoped" if len(subscores) < len(CATEGORIES) else "assessed"
            ),
            "unassessed": [category for category in CATEGORIES if category not in covered
                           and not (category == "security" and coverage["status"] == "complete_no_findings")],
            "duplicates_merged": len(valid) - len(findings), "invalid_findings": invalid,
        },
        "security_coverage": coverage,
    }
