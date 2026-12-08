import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4
from xml.etree import ElementTree

from app.analyzers.adapters import ADAPTERS, RULE_GROUPS
from app.analyzers.native_security import CUSTOM
from app.analyzers.security_rules import BANDIT_RULES, RULES
from app.schemas.review import (
    SUFFIXES,
    Analysis,
    AnalyzerStatus,
    EvidenceStep,
    Finding,
    SecurityEvidence,
)

CONFIG = Path("/opt/reviewer")
OUTPUT_CAP = 512 * 1024
logger = logging.getLogger("uvicorn.error")
TOOLS = {language: adapter.tools for language, adapter in ADAPTERS.items()}
CUSTOM_ENGINES = {"python-flow", "c-security", "cpp-security", "java-security", "js-security"}
SEVERITY = {"error": "high", "warning": "medium", "style": "low", "information": "info"}
CPP_CATEGORIES = {"performance": "performance", "style": "style", "information": "maintainability"}
CPP_SECURITY = {
    "getsCalled": ("unsafe-input", "high"),
    "bufferAccessOutOfBounds": ("unsafe-copy", "high"),
    "outOfBounds": ("bounds", "high"),
    "arrayIndexOutOfBounds": ("bounds", "high"),
    "zerodiv": ("divide", "high"),
    "zerodivcond": ("divide", "medium"),
    "deallocuse": ("use-after-free", "high"),
    "doubleFree": ("double-free", "high"),
    "nullPointer": ("null-pointer", "medium"),
    "integerOverflow": ("integer-overflow", "high"),
    "negativeMemoryAllocationSize": ("allocation", "high"),
    "mismatchAllocDealloc": ("invalid-free", "high"),
}


def arguments(tool: str, filename: str, language: str | None = None) -> list[str]:
    commands = {
        "ruff": ["check", "--isolated", "--no-cache", "--ignore-noqa", "--output-format=json",
                 "--select=E,F,B,SIM,PERF", filename],
        "bandit": ["-q", "--ignore-nosec", "-f", "json", "-c", str(CONFIG / "bandit.yaml"), filename],
        "eslint": ["--no-config-lookup", "--no-inline-config", "--config", str(CONFIG / "eslint.config.mjs"),
                   "--format", "json", filename],
        "cppcheck": ["--enable=warning,style,performance,portability", "--xml",
                     "--xml-version=2", "--error-exitcode=1",
                     "--language=c" if language == "c" or filename.endswith(".c") else "--language=c++", filename],
        "pmd": ["check", "--no-cache", "-d", filename, "-R", str(CONFIG / "pmd.xml"), "-f", "json"],
        "python-flow": ["-m", "app.analyzers.python_security", filename],
        "c-security": ["-m", "app.analyzers.native_security", "c-security", filename],
        "cpp-security": ["-m", "app.analyzers.native_security", "cpp-security", filename],
        "java-security": ["-m", "app.analyzers.native_security", "java-security", filename],
        "js-security": [str(CONFIG / "javascript-security.mjs"), filename],
    }
    return commands[tool]


def validate_dispatch() -> None:
    if ADAPTERS.keys() != SUFFIXES.keys():
        raise RuntimeError("Analyzer profiles and upload languages differ")
    for language, profile in ADAPTERS.items():
        if not profile.required_security or not set(profile.required_security) <= set(profile.tools):
            raise RuntimeError(f"Missing security analyzer dispatch for {language}")
        if len(set(profile.tools)) != len(profile.tools):
            raise RuntimeError(f"Duplicate analyzer dispatch for {language}")
        for engine in profile.tools:
            if engine not in RULE_GROUPS:
                raise RuntimeError(f"Missing rule inventory for {engine}")
            arguments(engine, "Review" + SUFFIXES[language][0], language)
    for rule in [*RULES.values(), *CUSTOM.values()]:
        if not (rule.cwe.startswith("CWE-") and rule.title and rule.impact and rule.preconditions and rule.remediation):
            raise RuntimeError("A security rule has incomplete report metadata")


def invoke(
    executable: str, args: list[str], folder: Path, *, wall_seconds: int = 12, cpu_seconds: int = 10
) -> tuple[int, bytes, bytes]:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(folder), "TMPDIR": str(folder),
        "LANG": "C.UTF-8", "JAVA_TOOL_OPTIONS": "-Xmx256m -XX:ActiveProcessorCount=2",
        "NODE_OPTIONS": "--max-old-space-size=256",
    }
    with (folder / "stdout").open("w+b") as stdout, (folder / "stderr").open("w+b") as stderr:
        process = subprocess.Popen(
            [sys.executable, "-m", "app.analyzers.limits", str(cpu_seconds), executable, *args],
            cwd=folder, env={**env, "PYTHONPATH": str(Path(__file__).resolve().parents[2])},
            stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL, start_new_session=True,
        )
        try:
            code = process.wait(timeout=wall_seconds)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
            raise
        stdout.seek(0)
        stderr.seek(0)
        output, errors = stdout.read(OUTPUT_CAP), stderr.read(OUTPUT_CAP)
        if len(output) == OUTPUT_CAP or len(errors) == OUTPUT_CAP:
            raise ValueError("Analyzer output limit reached")
        return code, output, errors


def finding(tool, rule, category, severity, title, description, start, end=None):
    return Finding(
        id=uuid4().hex, source="static_analysis", tool=tool, rule_id=str(rule)[:80],
        category=category, severity=severity, title=str(title)[:160],
        description=str(description)[:1200], line_start=int(start),
        line_end=max(int(start), int(end or start)),
    )


def ruff_category(rule):
    if rule in {"F401", "F841"}:
        return "style"
    if rule and rule.startswith("SIM"):
        return "maintainability"
    if not rule or rule == "invalid-syntax" or rule.startswith(("F", "B", "E9")):
        return "bug"
    return "performance" if rule.startswith("PERF") else "style"


def parse(tool: str, output: bytes, errors: bytes) -> list[Finding]:
    if tool == "cppcheck":
        if b"<!DOCTYPE" in errors or b"<!ENTITY" in errors:
            raise ValueError("Invalid analyzer XML")
        findings = []
        for entry in ElementTree.fromstring(errors).findall("./errors/error"):
            location = entry.find("location")
            if location is None or int(location.get("line", 0)) <= 0:
                continue
            rule_id = entry.attrib["id"]
            mapped = CPP_SECURITY.get(rule_id)
            item = finding(tool, rule_id, "security" if mapped else CPP_CATEGORIES.get(
                entry.get("severity"), "bug"), mapped[1] if mapped else SEVERITY.get(entry.get("severity"), "low"),
                entry.get("msg", rule_id), entry.get("verbose", ""), location.attrib["line"])
            if mapped:
                notes = [
                    EvidenceStep(line=int(step.attrib["line"]), kind="propagation",
                                 label="Related Cppcheck diagnostic location")
                    for step in entry.findall("location")[1:]
                    if step.get("file") == location.get("file") and int(step.get("line", 0)) > 0
                ][:9]
                item.security = CUSTOM[mapped[0]].evidence(
                    "pattern" if rule_id == "getsCalled" else "potential",
                    [*notes, EvidenceStep(line=item.line_start, kind="sink", label="Cppcheck diagnostic location")],
                )
            if column := int(location.get("column", 0)):
                item.column = column
            findings.append(item)
        return findings
    data = json.loads(output)
    if tool == "ruff":
        return [
            finding(tool, item["code"] or "syntax", ruff_category(item["code"]),
                    "medium" if item["code"] in {None, "invalid-syntax"} else "low",
                    item["message"], item["message"], item["location"]["row"],
                    item["end_location"]["row"])
            for item in data
        ]
    if tool == "bandit":
        if data["errors"]:
            raise ValueError("Bandit could not parse the file")
        findings = []
        for item in data["results"]:
            severity = str(item["issue_severity"]).lower()
            if severity not in {"high", "medium", "low"}:
                continue
            rule_id = item["test_id"]
            category = {"B113": "performance", "B110": "maintainability", "B112": "maintainability"}.get(
                rule_id, "security"
            )
            mapped = RULES.get(BANDIT_RULES.get(rule_id, ""))
            description = ("Bandit found a credential-shaped literal. Its value is omitted."
                           if BANDIT_RULES.get(rule_id) == "credential" else item["issue_text"])
            entry = finding(
                tool, rule_id, category, severity, item["test_name"].replace("_", " "), description,
                item["line_number"], max(item["line_range"], default=item["line_number"]),
            )
            entry.confidence = {"HIGH": 0.9, "MEDIUM": 0.65, "LOW": 0.35}.get(item.get("issue_confidence"))
            if isinstance(item.get("col_offset"), int) and item["col_offset"] >= 0:
                entry.column = item["col_offset"] + 1
            if category == "security":
                cwe_id = (item.get("issue_cwe") or {}).get("id")
                entry.security = mapped.evidence("pattern") if mapped else SecurityEvidence(
                    status="pattern", cwe=f"CWE-{cwe_id}" if isinstance(cwe_id, int) and cwe_id > 0 else None,
                    preconditions="Review the call site and relevant runtime configuration.",
                    confidence_basis="Bandit reported a matching plugin diagnostic.",
                )
            findings.append(entry)
        return findings
    if tool == "eslint":
        entries = [
            finding(tool, item["ruleId"] or "syntax",
                    "security" if (item["ruleId"] or "").startswith("security/") else "bug",
                    "medium" if item["severity"] == 2 else "low", item["message"],
                    item["message"], item["line"], item.get("endLine"))
            for file in data for item in file["messages"] if item.get("line")
        ]
        identifiers = {
            "security/detect-non-literal-fs-filename": "CWE-22",
            "security/detect-unsafe-regex": "CWE-1333",
            "security/detect-eval-with-expression": "CWE-95",
        }
        for entry in entries:
            if entry.category == "security":
                entry.security = SecurityEvidence(status="pattern", cwe=identifiers.get(entry.rule_id),
                                                  confidence_basis="ESLint reported a matching plugin diagnostic.")
        return entries
    if data.get("processingErrors") or data.get("configurationErrors"):
        raise ValueError("PMD could not analyze the file")
    return [
        finding(tool, item["rule"], "security" if item["ruleset"] == "Security" else "maintainability",
                "medium" if item["priority"] <= 2 else "low", item["rule"], item["description"],
                item["beginline"], item.get("endline"))
        for file in data.get("files", []) for item in file["violations"]
    ]


def unavailable(language: str) -> Analysis:
    return Analysis(
        findings=[], analyzers=[AnalyzerStatus(tool=tool, status="unavailable")
                                for tool in TOOLS[language]]
    )


def analyze(language: str, code: str, filename: str) -> Analysis:
    result = unavailable(language)
    if sys.platform != "linux":
        return result
    suffix = Path(filename).suffix.lower()
    line_count = len(code.split("\n"))
    reachability = []
    accepted_exit_codes = {
        "ruff": {0, 1}, "bandit": {0, 1}, "eslint": {0, 1}, "cppcheck": {0, 1}, "pmd": {0, 4},
        **dict.fromkeys(CUSTOM_ENGINES, {0}),
    }
    with TemporaryDirectory(prefix="review-") as temp:
        folder = Path(temp)
        source = folder / f"Review{suffix if suffix in SUFFIXES[language] else SUFFIXES[language][0]}"
        source.write_text(code, encoding="utf-8", newline="\n")
        for state in result.analyzers:
            tool = state.tool
            executable = (shutil.which("node") if tool == "js-security" else
                          sys.executable if tool in CUSTOM_ENGINES else shutil.which(tool))
            if not executable:
                continue
            started = time.monotonic()
            try:
                limits = {"wall_seconds": 25, "cpu_seconds": 18} if tool == "pmd" else {}
                exit_code, output, errors = invoke(
                    executable, arguments(tool, source.name, language), folder, **limits
                )
                if exit_code not in accepted_exit_codes[tool]:
                    logger.warning("analyzer_exit tool=%s exit_code=%s", tool, exit_code)
                    state.status = "failed"
                    continue
                if tool in CUSTOM_ENGINES:
                    payload = json.loads(output)
                    detected = [Finding.model_validate(item) for item in payload["findings"]]
                    state.checks_run = payload["checks_run"]
                    if tool in {"python-flow", "js-security"}:
                        result.syntax_valid = result.syntax_valid is not False and payload["syntax_valid"]
                    elif tool in {"c-security", "cpp-security"}:
                        reachability = payload["reachability"]
                    if payload.get("limited"):
                        result.engine_limits_hit.append(tool)
                else:
                    detected = parse(tool, output, errors)
                    if any(item.rule_id in {"syntax", "invalid-syntax", "syntaxError"} for item in detected):
                        result.syntax_valid = False
                    elif tool in {"ruff", "eslint"} and result.syntax_valid is None:
                        result.syntax_valid = True
                if tool in CUSTOM_ENGINES and len(detected) >= (150 if tool == "python-flow" else 200):
                    result.engine_limits_hit.append(tool)
                result.findings.extend(item for item in detected if item.line_end <= line_count)
                state.diagnostic_rules = sorted({item.rule_id for item in detected})
                state.status = "completed"
            except (OSError, ValueError, KeyError, TypeError, ElementTree.ParseError,
                    subprocess.SubprocessError) as exc:
                logger.warning("analyzer_failed tool=%s reason=%s elapsed_ms=%s",
                               tool, type(exc).__name__, round((time.monotonic() - started) * 1000))
                state.status = "failed"
    for finding in result.findings:
        if finding.security and reachability:
            matches = [item["state"] for item in reachability
                       if item["start"] <= finding.line_start <= item["end"]]
            finding.security.reachability = matches[0] if len(matches) == 1 else "unknown"
    if len(result.findings) > 250:
        priority = {severity: index for index, severity in enumerate(("critical", "high", "medium", "low", "info"))}
        result.findings.sort(key=lambda item: (
            priority[item.severity], not (item.security and item.security.status == "traced"), item.line_start
        ))
        result.truncated_findings = len(result.findings) - 250
        result.findings = result.findings[:250]
    return result
