import re
from copy import deepcopy
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer


def report_snapshot(review: dict) -> dict:
    snapshot = deepcopy({key: value for key, value in review.items() if key != "code"})
    result = snapshot["result"]
    result["findings"].sort(key=lambda item: (
        ("critical", "high", "medium", "low", "info").index(item["severity"]),
        item["line_start"],
    ))
    for item in result["findings"]:
        if item.get("tool") == "bandit" and item.get("rule_id") in {"B105", "B106", "B107"}:
            item["description"] = "Bandit reported a credential-shaped literal. Its value is omitted."
            item["snippet"] = "[Credential evidence omitted]"
            item["suggested_fix"] = None
        if fix := item.get("suggested_fix"):
            for field in ("before", "after"):
                fix[field] = redact_code_literals(fix[field])
    for test in result["tests"]:
        test["code"] = redact_code_literals(test["code"])
    return snapshot


def redact_code_literals(code: str) -> str:
    if any(mark in code for mark in ("'''", '"""', chr(96))):
        return "[Code omitted because it may contain multiline literals]"
    return "\n".join(
        "[Source literal omitted]" if any(mark in line for mark in ("'", '"', chr(96))) else line
        for line in code.split("\n")
    )


def sections(review: dict):
    result = review["result"]
    coverage = result.get("security_coverage", {})
    names = {
        "complete_with_findings": "Configured security checks completed with findings",
        "complete_no_findings": "No findings in configured security checks",
        "incomplete": "Security scan incomplete",
        "unavailable": "Security scanner unavailable",
    }
    yield "Review summary", (
        f"{review['title']}\n{review['filename']} · {review['language']}\n"
        f"Analyzer language: {result.get('analysis_language', review['language'])}\n"
        f"Submitted: {review['created_at']}\nScan completed: {result.get('scanned_at', 'Unrecorded')}\n"
        f"Overall score: {review['score'] if review['score'] is not None else 'Unavailable'}\n"
        f"AI coverage: {result['ai_coverage']}\n"
        f"Validated AI chunks: {result.get('ai_reviewed_chunks', 'Unrecorded')}\n"
        + "\n".join(f"{item['tool']}: {item['status']}" for item in result["analyzers"])
    )
    checks = []
    for engine in coverage.get("engines", []):
        checks.append(f"{engine['tool']} ({engine['status']}): {engine['configured_rules']}")
        if engine.get("checks_run") is not None:
            checks.append("Checks dispatched: " + (", ".join(engine["checks_run"]) or "None"))
        elif engine["status"] == "completed":
            checks.append("Individual rule execution is unavailable for this engine.")
        if engine.get("diagnostic_rules") is not None:
            checks.append("Diagnostic rules: " + (", ".join(engine["diagnostic_rules"]) or "None"))
    if coverage.get("unsupported_checks"):
        checks.append("Unsupported checks: " + ". ".join(coverage["unsupported_checks"]) + ".")
    yield "Security coverage", (
        names.get(coverage.get("status"), "Historical security coverage unrecorded")
        + "\n" + coverage.get("limitations", "Re-run this review for current coverage and scoring.")
        + "\n" + "\n".join(checks)
    )
    labels = ("bug", "security", "performance", "style", "maintainability")
    scoring = result.get("scoring", {})
    penalty = scoring.get("penalties", {})
    if "assessed_categories" in scoring:
        yield "Overall score basis", (
            f"{len(scoring['assessed_categories'])} of {scoring['total_categories']} categories "
            f"({scoring['status']}). " + (", ".join(scoring["assessed_categories"]) or "No categories graded")
        )
    yield "Quality subscores", "\n".join(
        f"{label}: {result['subscores'][label]}/100" + (
            f" · {penalty[label]} deduction points" if label in penalty else ""
        ) if label in result["subscores"] else (
            "security: No numeric score; see security coverage" if label == "security" else f"{label}: Unassessed"
        )
        for label in labels
    )
    counts = result.get("severity_counts", {})
    yield "Findings by severity", "\n".join(
        [f"Total: {len(result['findings'])}"]
        + [f"{label}: {counts.get(label, 0)}" for label in ("critical", "high", "medium", "low", "info")]
    )
    if "security_counts" in result:
        yield "Security evidence", "\n".join(
            f"{label}: {result['security_counts'].get(label, 0)}" for label in ("traced", "potential", "pattern")
        )
    critical = [item for item in result["findings"] if item["severity"] == "critical"]
    yield "Remediation priority", (
        "Review critical and high-severity findings first, then address findings by severity.\n"
        + ("\n".join(f"Critical · line {item['line_start']} · {item['title']}" for item in critical)
           if critical else "No critical findings were recorded.")
    )
    if result.get("scan_configuration"):
        yield "Scan configuration", "\n".join(
            f"{key}: {value}" for key, value in result["scan_configuration"].items()
        )
    if result["notes"]:
        yield "Coverage notes", "\n".join(result["notes"])
    for label, key in (("Explanation", "explanation"), ("Performance", "performance")):
        if result[key]:
            yield label, result[key]
    for finding in result["findings"]:
        metadata = finding.get("security") or {}
        confidence = finding.get("confidence")
        start, end = finding["line_start"], finding["line_end"]
        location = f"line {start}" if start == end else f"lines {start}-{end}"
        if finding.get("column") is not None:
            location += f", column {finding['column']}"
        if finding.get("filename"):
            location = f"{finding['filename']} · {location}"
        evidence = [
            f"{metadata.get('status', '—')} · {metadata.get('cwe') or 'CWE unavailable'} · "
            f"{metadata.get('owasp') or 'OWASP mapping unavailable'}" if metadata else "",
            f"Confidence: {confidence:.0%}" if confidence is not None else "",
            metadata.get("confidence_basis"),
            {
                "from_main": "Direct call path from main",
                "not_seen_from_main": "No direct call path from main found",
                "unknown": "Entry-point reachability unknown",
            }.get(metadata.get("reachability")),
            f"Impact: {metadata['impact']}" if metadata.get("impact") else "",
            f"Preconditions: {metadata['preconditions']}" if metadata.get("preconditions") else "",
            f"Remediation: {metadata['remediation']}" if metadata.get("remediation") else "",
            f"Safer example: {metadata['safe_example']}" if metadata.get("safe_example") else "",
            *[f"Line {item['line']} · {item['kind']} · {item['label']}" for item in metadata.get("steps", [])],
            ("Also reported by " + ", ".join(finding["corroborating_rules"]))
            if finding.get("corroborating_rules") else "",
            finding.get("snippet") or "",
        ]
        yield "Finding", (
            f"{finding['severity'].upper()} · {finding['source']} · {finding['tool']} · "
            f"{finding['rule_id']} · {location}\n"
            f"{finding['title']}\n{finding['description']}\n" + "\n".join(item for item in evidence if item)
        )
        if fix := finding["suggested_fix"]:
            check = finding["verification"]
            verification = (
                f"\n{check['status']}: {check['detail']} ({check['new_findings']} new)\n"
                f"Syntax: {check.get('syntax', 'unavailable')}. Submitted tests were not executed."
                if check else ""
            )
            yield "AI-suggested fix · verify before applying", (
                f"{fix['explanation']}{verification}\n\nBefore\n{fix['before']}\n\nAfter\n{fix['after']}"
            )
    for test in result["tests"]:
        yield f"{result['test_framework']} tests · lines {test['line_start']}–{test['line_end']}", test["code"]


def markdown(review: dict) -> bytes:
    blocks = ["# Code review"]
    for heading, value in sections(review):
        longest = max((len(match.group()) for match in re.finditer(r"\x60+", value)), default=0)
        fence = "\x60" * max(3, longest + 1)
        blocks.append(f"## {heading}\n\n{fence}text\n{value}\n{fence}")
    return ("\n\n".join(blocks) + "\n").encode()


def pdf(review: dict) -> bytes:
    output = BytesIO()
    styles = getSampleStyleSheet()
    styles["Title"].textColor = colors.HexColor("#162e46")
    styles["Title"].fontSize = 24
    styles["Title"].leading = 29
    styles["Title"].alignment = 0
    styles["Heading2"].textColor = colors.HexColor("#214d72")
    styles["Heading2"].keepWithNext = True
    styles["BodyText"].leading = 14
    story = [Paragraph("Code review report", styles["Title"])]
    for heading, value in sections(review):
        story.append(Paragraph(escape(heading), styles["Heading2"]))
        for line in value.split("\n"):
            clean = "".join(char for char in line if char.isprintable() or char == "\t")
            story.append(Paragraph(escape(clean.expandtabs(4)) or " ", styles["BodyText"]))
        story.append(Spacer(1, 8))
    def footer(canvas, document):
        canvas.saveState()
        canvas.setFillColor(colors.HexColor("#526476"))
        canvas.setFont("Helvetica", 9)
        canvas.drawString(document.leftMargin, 40, "AI Code Reviewer")
        canvas.drawRightString(document.pagesize[0] - document.rightMargin, 40, f"Page {document.page}")
        canvas.restoreState()

    SimpleDocTemplate(output, title="Code review", author="AI Code Reviewer", topMargin=54, bottomMargin=54).build(
        story, onFirstPage=footer, onLaterPages=footer,
    )
    return output.getvalue()
