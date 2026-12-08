"""Resumable direct-engine evaluation. Generated programs are parsed, never run."""

import argparse
import ctypes
import hashlib
import json
import os
import random
import sqlite3
import subprocess
import time
from collections import Counter
from pathlib import Path

from app.analyzers.native_security import inspect as scan_native
from app.analyzers.python_security import inspect as scan_python
from app.schemas.review import Finding
from app.services.scoring import distinct_findings
from app.tests.round5_corpus import EXTENSIONS, SCENARIOS, SPLITS, build_source, hardening_scenarios

ROOT = Path(__file__).resolve().parents[3]
CONTRACT = 2
BATCH = 256


def dump(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def fingerprint(language):
    shared = [
        ROOT / "backend/app/analyzers/credentials.py",
        ROOT / "backend/app/analyzers/security_rules.py",
        ROOT / "backend/app/services/scoring.py",
        ROOT / "backend/app/schemas/review.py",
        Path(__file__), Path(__file__).with_name("round5_corpus.py"),
    ]
    if language == "javascript":
        shared.extend(ROOT / "backend/analyzer-config" / name for name in (
            "javascript-security.mjs", "round5-batch.mjs", "package-lock.json",
        ))
    else:
        shared.append(ROOT / f"backend/app/analyzers/{'python' if language == 'python' else 'native'}_security.py")
    return hashlib.sha256(b"".join(path.read_bytes() for path in shared)).hexdigest()


def working_set():
    if os.name != "nt":
        import resource

        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak * (1 if os.uname().sysname == "Darwin" else 1024)
    from ctypes import wintypes

    class Counters(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in (
                "PeakWorkingSet", "WorkingSet", "QuotaPeakPagedPool", "QuotaPagedPool",
                "QuotaPeakNonPagedPool", "QuotaNonPagedPool", "PagefileUsage", "PeakPagefileUsage",
            )
        ]
    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    ctypes.windll.kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    getter = ctypes.windll.psapi.GetProcessMemoryInfo
    getter.argtypes = (wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD)
    getter.restype = wintypes.BOOL
    if not getter(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        return None
    return counters.PeakWorkingSet


class Scanner:
    def __init__(self, language):
        self.language = language
        self.process = None
        self.rss = 0
        self.cpu = 0

    def __enter__(self):
        if self.language == "javascript":
            self.process = subprocess.Popen(
                ["node", str(ROOT / "backend/analyzer-config/round5-batch.mjs")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8", bufsize=1,
            )
        return self

    def __exit__(self, exc_type, exc, traceback):
        if self.process:
            self.process.stdin.close()
            self.process.stdout.close()
            self.process.wait(timeout=10)

    def scan(self, identifier, source):
        if self.language == "javascript":
            self.process.stdin.write(dump({"id": identifier, "source": source}) + "\n")
            self.process.stdin.flush()
            response = json.loads(self.process.stdout.readline())
            if response["id"] != identifier:
                raise RuntimeError("JavaScript scanner protocol desynchronized")
            self.rss = max(self.rss, response.get("rss", 0))
            self.cpu = max(self.cpu, sum(response.get("cpu", {}).values()) / 1_000_000)
            return [Finding.model_validate(item) for item in response.get("findings", [])], response.get("checks", []), response.get("error")
        if self.language == "python":
            syntax, detected, checks = scan_python(source)
            return detected, checks, None if syntax else "syntax_error"
        detected, checks, _ = scan_native(f"{self.language}-security", source)
        return detected, checks, None


def quota_plan(language, total, seed, hardening=False):
    ordered = []
    for split, share in SPLITS.items():
        profiles = hardening_scenarios(language) if hardening else SCENARIOS[language]
        families = [scenario for scenario in profiles if scenario.split == split]
        whole, remaining = divmod(total * share // 100, len(families))
        for index, scenario in enumerate(families):
            count = whole + int(index < remaining)
            for candidate in range(count):
                ordered.append((scenario, candidate % 2 == 1, candidate // 2))
    random.Random(seed).shuffle(ordered)
    return ordered


def signature(items):
    return [
        {"rule": item.rule_id, "tool": item.tool, "start": item.line_start, "end": item.line_end,
         "severity": item.severity, "cwe": item.security.cwe if item.security else None,
         "column": item.column, "evidence": item.security.status if item.security else None,
         "confidence": item.confidence, "corroboration": item.corroborating_rules}
        for item in items if item.category == "security"
    ]


def match_case(expected, findings):
    if expected["status"] == "ambiguous":
        return dict(tp=0, fp=0, fn=0, case="ambiguous", matched=None)
    if expected["status"] == "secure":
        return dict(tp=0, fp=len(findings), fn=0, case="fp" if findings else "tn", matched=None)
    for index, finding in enumerate(findings):
        if (finding["cwe"] == expected["cwe"]
                and finding["start"] <= expected["line_end"] and finding["end"] >= expected["line_start"]):
            return dict(tp=1, fp=len(findings) - 1, fn=0, case="tp", matched=index)
    # A finding at the wrong anchor or with another CWE stays unmatched.
    return dict(tp=0, fp=len(findings), fn=1, case="tp" if findings else "fn", matched=None)


def progress(db, language, stats, total, directory):
    rows = db.execute("SELECT status,count(*) FROM cases GROUP BY status").fetchall()
    status = {"generated": total, "processed": sum(value for _, value in rows),
              "statuses": dict(rows), "language": language, **stats}
    interim = directory / f"{language}-progress.tmp"
    interim.write_text(dump(status), encoding="utf-8")
    interim.replace(directory / f"{language}-progress.json")


def run(directory, language, total, seed, repeat_limit, hardening=False):
    if total < 100 or total % 10:
        raise ValueError("Per-language count must be at least 100 and a multiple of ten")
    directory.mkdir(parents=True, exist_ok=True)
    plan = quota_plan(language, total, seed, hardening)
    guard_base = 64 if hardening else 0
    snapshot = fingerprint(language)
    start = time.perf_counter()
    cpu_start = time.process_time()
    with sqlite3.connect(directory / f"{language}.sqlite") as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS cases (
                id TEXT PRIMARY KEY, source TEXT NOT NULL, structure TEXT UNIQUE NOT NULL, sha256 TEXT UNIQUE NOT NULL,
                expected TEXT NOT NULL, actual TEXT NOT NULL, status TEXT NOT NULL, ms REAL NOT NULL, loc INTEGER NOT NULL
            );
        """)
        config = dump({"fingerprint": snapshot, "count": total, "seed": seed, "contract": CONTRACT,
                       "repeats": repeat_limit, "hardening": hardening})
        prior = db.execute("SELECT value FROM metadata WHERE name='configuration'").fetchone()
        if prior and prior[0] != config:
            raise ValueError("Resume requires the same generator, engine, seed, and case count")
        db.execute("INSERT OR IGNORE INTO metadata VALUES ('configuration', ?)", (config,))
        old_stats = db.execute("SELECT value FROM metadata WHERE name='usage'").fetchone()
        accumulated = json.loads(old_stats[0]) if old_stats else {}
        old_repeats = db.execute("SELECT value FROM metadata WHERE name='consistency'").fetchone()
        checks = json.loads(old_repeats[0]) if old_repeats else {}
        seen = set(db.execute("SELECT id FROM cases").fetchall())
        used = {value for value, in db.execute("SELECT structure FROM cases")}
        collisions = accumulated.get("structure_collisions", 0)
        sequence_offset = Counter()
        repeat_at = set(range(0, total, max(1, total // max(1, repeat_limit)))) if repeat_limit else set()
        with Scanner(language) as scanner:
            for index, (family, risky, variant) in enumerate(plan):
                index += 1
                identifier = f"{language}-{index:05}"
                if (identifier,) in seen:
                    continue
                body, line, shape, strategy = build_source(language, family, risky, variant, guard_base)
                if shape in used:
                    # Keep regular variants available for resumed runs. Collision
                    # variants start in a disjoint deterministic sequence.
                    group = (family.key, risky)
                    while shape in used:
                        sequence_offset[group] += 1
                        collisions += 1
                        body, line, shape, strategy = build_source(language, family, risky, total + sequence_offset[group], guard_base)
                used.add(shape)
                digest = hashlib.sha256(body.encode()).hexdigest()
                status = "ambiguous" if risky and family.ambiguous else "vulnerable" if risky else "secure"
                expected = {"id": identifier, "language": language, "family": family.key, "split": family.split,
                            "category": family.category, "status": status, "severity": family.severity if status == "vulnerable" else None,
                            "cwe": f"CWE-{family.cwe}" if risky else None, "line_start": line if risky else None,
                            "line_end": line if risky else None, "description": f"{family.category}, {status} branch of {family.key}",
                            "source_sha256": digest, "structure_sha256": shape, "extension": EXTENSIONS[language],
                            "companion": "service-contract.txt" if status == "ambiguous" else None, **strategy}
                started = time.perf_counter()
                try:
                    raw, deployed_checks, error = scanner.scan(identifier, body)
                    if len(raw) >= (150 if language in {"python", "javascript"} else 200):
                        error = error or "analysis_limit"
                    findings = signature(distinct_findings(raw))
                    duplicated = sum(item.category == "security" for item in raw) - len(findings)
                    actual = dict(findings=findings, checks=deployed_checks, error=error, duplicate_merges=duplicated)
                    if index in repeat_at and not error:
                        other, other_checks, other_error = scanner.scan(identifier, body)
                        checks[identifier] = (signature(distinct_findings(other)), other_checks, other_error) == (
                            findings, deployed_checks, error,
                        )
                    result = "error" if error else "completed"
                except (OSError, ValueError, RuntimeError, RecursionError) as exc:
                    actual = dict(findings=[], checks=[], error=type(exc).__name__, duplicate_merges=0)
                    result = "error"
                db.execute("INSERT INTO cases VALUES (?,?,?,?,?,?,?,?,?)", (
                    identifier, body, shape, digest, dump(expected), dump(actual), result,
                    (time.perf_counter() - started) * 1000, len(body.splitlines()),
                ))
                if index % BATCH == 0 or index == total:
                    stats = {"wall_seconds": accumulated.get("wall_seconds", 0) + time.perf_counter() - start,
                             "parent_cpu_seconds": accumulated.get("parent_cpu_seconds", 0) + time.process_time() - cpu_start,
                             "node_cpu_seconds": accumulated.get("node_cpu_seconds", 0) + scanner.cpu,
                             "python_peak_rss_bytes": max(accumulated.get("python_peak_rss_bytes", 0), working_set() or 0),
                             "node_peak_observed_rss_bytes": max(accumulated.get("node_peak_observed_rss_bytes", 0), scanner.rss),
                             "structure_collisions": collisions}
                    db.execute("INSERT OR REPLACE INTO metadata VALUES ('usage', ?)", (dump(stats),))
                    db.execute("INSERT OR REPLACE INTO metadata VALUES ('consistency', ?)", (dump(checks),))
                    db.commit()
                    progress(db, language, stats, total, directory)
        if fingerprint(language) != snapshot:
            raise RuntimeError("The scanner or corpus code changed during this evaluation")
        if db.execute("SELECT count(*) FROM cases").fetchone()[0] != total:
            raise RuntimeError("Incomplete case store")
        print(dump({"language": language, "cases": total, "fingerprint": snapshot}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--language", choices=SCENARIOS, required=True)
    parser.add_argument("--count", type=int, default=50_400)
    parser.add_argument("--seed", type=int, default=505)
    parser.add_argument("--repeats", type=int, default=100)
    parser.add_argument("--hardening", action="store_true")
    args = parser.parse_args()
    run(args.work, args.language, args.count, args.seed, args.repeats, args.hardening)


if __name__ == "__main__":
    main()
