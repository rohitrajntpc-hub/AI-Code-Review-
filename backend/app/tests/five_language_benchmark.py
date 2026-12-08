"""Run independent labelled static suites and compute micro and macro scores."""

import argparse
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path
from time import perf_counter

from app.analyzers.native_security import scan as scan_native
from app.analyzers.python_security import scan as scan_python
from app.tests.security_corpus import FAMILIES, Family, make_source

ROOT = Path(__file__).resolve().parents[3]
LANGUAGES = ("python", "c", "cpp", "java", "javascript")
ADDITIONAL = (
    Family("c", "C-FORMAT", "high", "printf(value); /* EXPECT */", 'printf("%s", value);'),
    Family("c", "C-UNSAFE-COPY", "high",
           "char output[10]; strcpy(output, value); /* EXPECT */",
           'char output[10]; snprintf(output, sizeof(output), "%s", value);'),
    Family("c", "C-UNSAFE-INPUT", "high",
           'char output[10]; scanf("%s", output); /* EXPECT */',
           'char output[10]; scanf("%9s", output);'),
    Family("c", "C-SHELL", "high", "system(value); /* EXPECT */", "puts(value);"),
    Family("c", "C-BOUNDS", "high",
           "int output[2] = {0}; output[2] = 1; /* EXPECT */",
           "int output[2] = {0}; output[1] = 1;"),
    Family("c", "C-CREDENTIAL", "high",
           'const char* api_key = "synthetic-example-value"; /* EXPECT */',
           'const char* api_key = getenv("BENCHMARK_KEY");'),
    Family("c", "C-USE-AFTER-FREE", "high",
           'int* item = malloc(sizeof(int)); free(item); printf("%d", *item); /* EXPECT */',
           'int* item = malloc(sizeof(int)); free(item); item = NULL; puts("released");'),
    Family("cpp", "CPP-UNSAFE-INPUT", "medium",
           "char input[10]; std::cin >> input; /* EXPECT */",
           "std::string input; std::cin >> input;"),
    Family("cpp", "CPP-USE-AFTER-FREE", "high",
           'int* item = new int(1); delete item; printf("%d", *item); /* EXPECT */',
           'int* item = new int(1); delete item; item = nullptr; puts("released");'),
    Family("cpp", "CPP-DIVIDE", "medium",
           "int divisor = atoi(value); int result = 100 / divisor; /* EXPECT */",
           "int divisor = atoi(value); if (divisor == 0) { return; } int result = 100 / divisor;"),
    Family("python", "flow-regex-repeat", "medium",
           '    pattern = re.compile(r"(a+)+$")\n    return pattern.match(value)  # EXPECT',
           '    pattern = re.compile(r"a+$")\n    return pattern.match(value)'),
    Family("python", "flow-temp", "medium",
           '    import os\n    path = "/tmp/" + str(os.getpid()) + ".txt"\n    open(path, "w")  # EXPECT',
           '    import tempfile\n    tempfile.NamedTemporaryFile(mode="w")'),
)


def scan_source(language, source):
    if language == "python":
        valid, findings = scan_python(source)
        if not valid:
            raise ValueError("Malformed Python benchmark source")
        return findings
    return scan_native(f"{language}-security", source)


def counts(language, variants, repetitions):
    result = dict.fromkeys(("cases", "risky", "clean", "unique", "tp", "fp", "fn"), 0)
    families = [family for family in (*FAMILIES, *ADDITIONAL) if family.language == language]
    result["repeats"] = repetitions
    result["mismatches"] = []
    unique = set()
    for family in families:
        for case in range(variants):
            for label, template in (("risky", family.risky), ("clean", family.clean)):
                body = template.replace("synthetic-example-value", f"synthetic-credential-{case}")
                source = make_source(family, body, case)
                unique.add(hashlib.sha256(source.encode()).digest())
                result["cases"] += 1
                result[label] += 1
                expected = Counter(
                    (family.rule, line_number, family.severity)
                    for line_number, line in enumerate(source.splitlines(), 1) if "EXPECT" in line
                )
                actual = Counter(
                    (item.rule_id, item.line_start, item.severity)
                    for item in scan_source(language, source) if item.category == "security"
                )
                result["tp"] += sum((expected & actual).values())
                result["fp"] += sum((actual - expected).values())
                result["fn"] += sum((expected - actual).values())
                if expected != actual and len(result["mismatches"]) < 12:
                    result["mismatches"].append({
                        "case": case, "rule": family.rule, "label": label,
                        "expected": sorted(expected.elements()), "actual": sorted(actual.elements()),
                    })
    for index in range(repetitions):
        family = families[index % len(families)]
        source = make_source(family, family.risky, index % 4)
        signatures = [
            sorted((item.rule_id, item.line_start, item.column, item.severity, item.security.status)
                   for item in scan_source(language, source)) for _ in range(2)
        ]
        if signatures[0] != signatures[1]:
            raise AssertionError(f"Unstable result for {language}/{family.rule}")
    result["unique"] = len(unique)
    return result


def metrics(tp, fp, fn):
    return {
        "precision": tp / (tp + fp) if tp + fp else None,
        "recall": tp / (tp + fn) if tp + fn else None,
        "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--language", choices=LANGUAGES, action="append")
    parser.add_argument("--variants", type=int, default=1350)
    parser.add_argument("--js-variants", type=int, default=720)
    parser.add_argument("--repeats", type=int, default=256)
    args = parser.parse_args()
    if min(args.variants, args.js_variants) < 1 or args.repeats < 0:
        parser.error("Variant counts must be positive and repeat counts must be nonnegative.")
    report = {}
    started = perf_counter()
    for language in dict.fromkeys(args.language or LANGUAGES):
        if language == "javascript":
            process = subprocess.run(
                ["node", str(ROOT / "backend/analyzer-config/javascript-benchmark.mjs"),
                 str(ROOT / "tests/benchmarks/javascript"), str(args.js_variants), str(args.repeats)],
                check=True, capture_output=True, text=True, timeout=240,
            )
            result = json.loads(process.stdout)
        else:
            result = counts(language, args.variants, args.repeats)
        result.update(metrics(result["tp"], result["fp"], result["fn"]))
        report[language] = result
    combined = {
        key: sum(result[key] for result in report.values())
        for key in ("cases", "unique", "risky", "clean", "repeats", "tp", "fp", "fn")
    }
    combined["micro"] = metrics(combined["tp"], combined["fp"], combined["fn"])
    combined["macro"] = {}
    for key in ("precision", "recall", "f1"):
        values = [result[key] for result in report.values() if result[key] is not None]
        combined["macro"][key] = sum(values) / len(values) if values else None
    print(json.dumps({"languages": report, "combined": combined, "seconds": round(perf_counter() - started, 3)},
                     indent=2))
    return int(bool(combined["fp"] or combined["fn"]))


if __name__ == "__main__":
    raise SystemExit(main())
