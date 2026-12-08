import logging
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath
from threading import BoundedSemaphore
from uuid import uuid4

import httpx
from sqlalchemy import update

from app.analyzers.runner import unavailable
from app.core.config import Settings
from app.llm.provider import ProviderError, get_result
from app.models.db import Review, utc_now
from app.schemas.review import FRAMEWORKS, Analysis, Finding, FixCheck, SecurityEvidence
from app.services.scoring import WEIGHTS, distinct_findings, score_findings

logger = logging.getLogger("reviewer")
CHUNK_BYTES = 12_000
MAX_CHUNKS = 12
MAX_ANALYZER_RESPONSE_BYTES = 2_000_000


def static(settings, language, code, filename) -> Analysis:
    fallback = unavailable(language)
    if not settings.analyzer_url:
        return fallback
    deadline = time.monotonic() + settings.analyzer_timeout
    try:
        with httpx.Client(timeout=settings.analyzer_timeout, trust_env=False) as client, client.stream(
            "POST", f"{settings.analyzer_url.rstrip('/')}/analyze",
            json={"language": language, "code": code, "filename": filename},
        ) as response:
            response.raise_for_status()
            output = bytearray()
            for chunk in response.iter_bytes():
                output.extend(chunk)
                if len(output) > MAX_ANALYZER_RESPONSE_BYTES or time.monotonic() > deadline:
                    raise ValueError("Analyzer response exceeded review limits")
            return Analysis.model_validate_json(output)
    except (httpx.HTTPError, ValueError):
        for state in fallback.analyzers:
            state.status = "failed"
        return fallback


def chunks(code):
    first = 1
    buffer = []
    size = 0
    for line_no, line in enumerate(code.split("\n"), 1):
        length = len(line.encode("utf-8")) + 1
        if buffer and size + length > CHUNK_BYTES:
            yield first, line_no - 1, "\n".join(buffer)
            buffer, size = [], 0
        if length > CHUNK_BYTES:
            yield line_no, line_no, None
        else:
            if not buffer:
                first = line_no
            buffer.append(line)
            size += length
    if buffer:
        yield first, first + len(buffer) - 1, "\n".join(buffer)


def related(left: Finding, right: Finding) -> bool:
    if left.line_end < right.line_start or right.line_end < left.line_start:
        return False
    if left.tool == right.tool and left.rule_id.casefold() == right.rule_id.casefold():
        return True
    if left.category == right.category == "security":
        return bool(left.security and right.security and left.security.cwe
                    and left.security.cwe == right.security.cwe and left.line_start == right.line_start
                    and (left.column is None or right.column is None or left.column == right.column))
    a, b = left.title.casefold(), right.title.casefold()
    if left.category != right.category:
        return False
    return a in b or b in a or (
        ("unused" in a or "never used" in a) and ("unused" in b or "never used" in b)
    )


def fingerprint(item: Finding) -> tuple[str, str, str]:
    return item.tool, item.rule_id, " ".join(item.title.casefold().split())


def diagnostic_position(item, first, last, replacement_lines):
    delta = replacement_lines - (last - first + 1)
    if item.line_end < first:
        return item.line_start, item.line_end
    if item.line_start > last:
        return item.line_start + delta, item.line_end + delta
    start = min(item.line_start, first)
    end = item.line_end + delta if item.line_end > last else first + max(0, replacement_lines - 1)
    return start, end


def verify(settings, language, filename, lines, baseline, finding):
    fix = finding.suggested_fix
    selected = "\n".join(lines[finding.line_start - 1:finding.line_end])
    if fix is None or selected != fix.before or fix.before == fix.after:
        return FixCheck(status="unverified", detail="Replacement does not match the original lines.")
    replacement = fix.after.split("\n") if fix.after else []
    first, last = finding.line_start, finding.line_end
    patched = "\n".join([*lines[:first - 1], *replacement, *lines[last:]])
    if not patched.strip():
        return FixCheck(status="inconclusive", detail="Replacement removes all nonblank source.")
    if len(patched.encode("utf-8")) > settings.max_upload_bytes:
        return FixCheck(status="unverified", detail="Replacement exceeds the source size limit.")
    available = {state.tool for state in baseline.analyzers if state.status == "completed"}
    if not available:
        return FixCheck(status="inconclusive", detail="No baseline analyzer completed.")
    rescanned = static(settings, language, patched, filename)
    if rescanned.syntax_valid is False:
        return FixCheck(status="rejected", syntax="invalid",
                        detail="The patched source failed a syntax check.")
    syntax = "valid" if rescanned.syntax_valid else "unavailable"
    completed = {state.tool for state in rescanned.analyzers if state.status == "completed"}
    comparable = available & completed
    baseline_findings = distinct_findings(baseline.findings)
    rescanned_findings = distinct_findings(rescanned.findings)
    original = Counter(
        (fingerprint(item), diagnostic_position(item, first, last, len(replacement)))
        for item in baseline_findings if item.tool in comparable
    )
    after = Counter(
        (fingerprint(item), (item.line_start, item.line_end))
        for item in rescanned_findings if item.tool in comparable
    )
    introduced = after - original
    new_count = sum(introduced.values())
    if any(
        (item.category == "security" or WEIGHTS[item.severity] >= WEIGHTS["high"])
        and (fingerprint(item), (item.line_start, item.line_end)) in introduced
        for item in rescanned_findings if item.tool in comparable
    ):
        return FixCheck(status="rejected", syntax=syntax, new_findings=new_count,
                        detail="The rescan found a new security or high-severity diagnostic.")
    matches = [item for item in baseline.findings if related(item, finding)]
    if not matches or not available <= completed or baseline.truncated_findings or rescanned.truncated_findings:
        return FixCheck(status="inconclusive", syntax=syntax, new_findings=new_count,
                        detail="No matching baseline finding or the rescan had incomplete coverage.")
    persists = False
    for match in matches:
        start, end = diagnostic_position(match, first, last, len(replacement))
        if any(item.tool == match.tool and item.rule_id == match.rule_id
               and item.line_start <= end and item.line_end >= start for item in rescanned.findings):
            persists = True
            break
    status = "persists" if persists else "resolved"
    return FixCheck(status=status, syntax=syntax, new_findings=new_count,
                    detail="Compared matching diagnostics before and after an isolated static rescan.")


def source_excerpt(lines, first, last):
    excerpt = []
    for line in lines[first - 1:min(last, first + 2)]:
        safe_line = line.split("#", 1)[0].split("//", 1)[0].rstrip()
        if any(mark in safe_line for mark in ("'", '"', chr(96))) or (
            "=" in safe_line and any(word in safe_line.lower() for word in ("password", "token", "secret", "key"))
        ):
            safe_line = "[Source literal omitted]"
        excerpt.append(safe_line[:180])
    return "\n".join(excerpt)


def review_source(settings: Settings, language: str, filename: str, code: str, analyzer_suffix=None) -> dict:
    if language == "cpp" and filename.lower().endswith(".c"):
        language = "c"
    analyzer_filename = filename
    if language == "javascript" and analyzer_suffix in {".jsx", ".mjs", ".cjs"}:
        analyzer_filename = str(PurePosixPath(filename).with_suffix(analyzer_suffix))
    baseline = static(settings, language, code, analyzer_filename)
    findings = list(baseline.findings)
    notes, explanations, performance, tests = [], [], [], []
    if baseline.syntax_valid is False:
        notes.append("The source did not pass syntax checks. Only categories with findings can be scored.")
    if baseline.truncated_findings:
        notes.append(f"Static result limit omitted {baseline.truncated_findings} lower-priority diagnostics.")
    if baseline.engine_limits_hit:
        notes.append("Finding limit reached by " + ", ".join(baseline.engine_limits_hit) + ".")
    lines = code.split("\n")
    calls, reviewed, ai_merged = 0, 0, 0
    framework = FRAMEWORKS[language]
    issue = settings.ai_configuration_issue
    coverage = "disabled" if settings.llm_provider == "disabled" else "not_configured"
    if issue:
        notes.append(issue)
    else:
        coverage = "complete"
        discarded = 0
        deadline = time.monotonic() + settings.ai_budget_seconds
        with httpx.Client(trust_env=False) as client:
            for first, last, piece in chunks(code):
                if calls == MAX_CHUNKS:
                    notes.append("Remaining source exceeded the AI chunk budget.")
                    coverage = "partial"
                    break
                if piece is None:
                    notes.append(f"AI skipped long line {first}.")
                    coverage = "partial"
                    continue
                calls += 1
                try:
                    result = get_result(settings, language, framework, first, piece, deadline, client)
                except ProviderError as exc:
                    notes.append(str(exc))
                    coverage = "partial" if reviewed else "failed"
                    break
                if not (result.explanation.strip() or result.performance.strip()
                        or result.tests.strip() or result.findings):
                    notes.append(f"AI returned no usable review content for lines {first}–{last}.")
                    coverage = "partial"
                    continue
                reviewed += 1
                if result.explanation:
                    explanations.append(f"Lines {first}–{last}: {result.explanation}")
                if result.performance:
                    performance.append(f"Lines {first}–{last}: {result.performance}")
                if result.tests:
                    tests.append({"line_start": first, "line_end": last, "code": result.tests})
                for item in result.findings:
                    if not first <= item.line_start <= item.line_end <= last:
                        discarded += 1
                        continue
                    fields = item.model_dump(exclude={"cwe", "impact", "preconditions", "remediation"})
                    evidence = SecurityEvidence(
                        status="potential", cwe=item.cwe, impact=item.impact or "",
                        preconditions=item.preconditions or "", remediation=item.remediation or "",
                    ) if item.category == "security" else None
                    finding = Finding(id=uuid4().hex, source="ai", tool=settings.llm_provider,
                                      security=evidence, **fields)
                    match = next((existing for existing in findings if related(existing, finding)), None)
                    if match is None:
                        findings.append(finding)
                    else:
                        ai_merged += 1
                        if match.line_start == finding.line_start and match.line_end == finding.line_end:
                            match.suggested_fix = match.suggested_fix or finding.suggested_fix
                        if finding.tool != match.tool and finding.tool not in match.corroborated_by:
                            match.corroborated_by.append(finding.tool)
        if discarded:
            notes.append(f"Discarded {discarded} AI finding(s) with out-of-range line numbers.")
            coverage = "partial"
        if not reviewed and coverage in {"complete", "partial"}:
            coverage = "not_reviewed"
    result = score_findings(findings, baseline, ai_complete=coverage == "complete", language=language)
    result["scoring"]["duplicates_merged"] += ai_merged
    fix_count = 0
    multiline_literal = any(mark in code for mark in ("'''", '"""', chr(96)))
    for item in result["findings"]:
        item.filename = filename
        if item.category == "security" and item.security is None:
            item.security = SecurityEvidence(status="potential")
        if item.security and item.security.cwe == "CWE-798":
            item.snippet = "[Credential evidence omitted]"
            item.suggested_fix = None
        elif multiline_literal:
            item.snippet = "[Source excerpt omitted because the file may contain multiline literals]"
        else:
            item.snippet = source_excerpt(lines, item.line_start, item.line_end)
        if item.suggested_fix is not None:
            fix_count += 1
            item.verification = verify(settings, language, analyzer_filename, lines, baseline, item) if (
                fix_count <= 3
            ) else FixCheck(status="unverified", detail="Per-review verification budget reached.")
    result["findings"] = [item.model_dump() for item in result["findings"]]
    result["security_counts"] = dict(Counter(
        item["security"]["status"] for item in result["findings"] if item["security"]
    ))
    return {
        **result,
        "analyzers": [state.model_dump(exclude_none=True) for state in baseline.analyzers],
        "provider": settings.llm_provider, "ai_coverage": coverage, "ai_reviewed_chunks": reviewed,
        "notes": notes, "scanned_at": utc_now().isoformat(),
        "analysis_language": language,
        "scan_configuration": {
            "ai_chunk_limit": MAX_CHUNKS, "ai_budget_seconds": settings.ai_budget_seconds,
            "max_source_bytes": settings.max_upload_bytes, "max_fix_rescans": 3,
            **({"javascript_parser_suffix": analyzer_suffix} if analyzer_suffix else {}),
        },
        "explanation": "\n\n".join(explanations), "performance": "\n\n".join(performance),
        "test_framework": framework, "tests": tests,
    }


class ReviewJobs:
    def __init__(self, settings, sessions):
        self.settings = settings
        self.sessions = sessions
        self.capacity = BoundedSemaphore(settings.review_concurrency * 5)
        self.executor = ThreadPoolExecutor(max_workers=settings.review_concurrency)

    def submit(self, identifier):
        self.executor.submit(self.run, identifier)

    def run(self, identifier):
        try:
            with self.sessions.begin() as db:
                claimed = db.execute(update(Review).where(
                    Review.id == identifier, Review.status == "queued"
                ).values(status="running"))
                if claimed.rowcount != 1:
                    return
                row = db.get(Review, identifier)
                language, filename, code, analyzer_suffix = row.language, row.filename, row.code, row.analyzer_suffix
            result = review_source(self.settings, language, filename, code, analyzer_suffix)
            with self.sessions.begin() as db:
                db.execute(update(Review).where(Review.id == identifier).values(
                    status="completed", result=result, score=result["score"],
                    highest_severity=result["highest_severity"], severity_counts=result["severity_counts"],
                ))
        except Exception:
            logger.error("review_job_failed")
            with self.sessions.begin() as db:
                db.execute(update(Review).where(Review.id == identifier).values(
                    status="failed", error="The review could not finish. Submit it again to retry."
                ))
        finally:
            self.capacity.release()
