"""Write one machine-readable result per case and aggregate Round 5 metrics."""

import argparse
import csv
import gzip
import json
import sqlite3
from collections import Counter, defaultdict
from contextlib import ExitStack
from pathlib import Path

from app.tests.round5_corpus import SCENARIOS
from app.tests.round5_runner import dump, match_case


def ratio(numerator, denominator):
    return round(numerator / denominator, 8) if denominator else None


def summarize(count):
    count = Counter(count)
    tp, fp, fn = (count[key] for key in ("finding_tp", "finding_fp", "finding_fn"))
    case_tp, case_fp, case_fn, case_tn = (count[key] for key in ("case_tp", "case_fp", "case_fn", "case_tn"))
    return dict(
        count,
        precision=ratio(tp, tp + fp), recall=ratio(tp, tp + fn), f1=ratio(2 * tp, 2 * tp + fp + fn),
        accuracy=ratio(case_tp + case_tn, case_tp + case_tn + case_fp + case_fn),
        case_precision=ratio(case_tp, case_tp + case_fp), case_recall=ratio(case_tp, case_tp + case_fn),
        case_f1=ratio(2 * case_tp, 2 * case_tp + case_fp + case_fn),
        severity_accuracy=ratio(count["severity_agrees"], count["severity_measured"]),
        line_accuracy=ratio(count["line_agrees"], count["line_measured"]),
        vulnerability_detection_rate=ratio(tp, tp + fn),
    )


def writer(stack, path, fields):
    stream = stack.enter_context(path.open("w", encoding="utf-8", newline=""))
    output = csv.writer(stream)
    output.writerow(fields)
    return output.writerow


def table(path, entries):
    fields = list(dict.fromkeys(key for entry in entries for key in entry))
    with path.open("w", encoding="utf-8", newline="") as stream:
        output = csv.DictWriter(stream, fieldnames=fields)
        output.writeheader()
        output.writerows(entries)


def review_expected(expected, source):
    if expected["status"] != "vulnerable":
        return expected
    # Audit internal evidence requirements without consulting scanner findings.
    ambiguous = {
        ("java", "hash"): "Weak digest selected, but no digest is used by a security operation.",
        ("java", "random"): "A weak random value is generated and discarded rather than used as a credential.",
        ("java", "network"): "Connection object is created, but the source shows no connection or I/O.",
        ("javascript", "key_write"): "The assigned primitive does not establish a prototype change or security-relevant property use.",
        ("javascript", "token"): "Decoded token data is returned, but downstream authentication use is unknown.",
    }
    key = (expected.get("language"), expected["family"])
    if key in ambiguous:
        return dict(expected, original_status="vulnerable", status="ambiguous", severity=None,
                    label_review=ambiguous[key])
    if key == ("java", "role"):
        return dict(expected, original_status="vulnerable", status="secure", severity=None, cwe=None,
                    generated_line=expected["line_start"], line_start=None, line_end=None,
                    label_review="The role branch and the default path return null. There is no authorization decision or protected action.")
    if expected["family"] != "heap_boundary":
        return expected
    # The authored scenario includes a cleanup statement after the write.
    # Locate the annotated behavior in source, independently of scanner output.
    matches = [index for index, line in enumerate(source.splitlines(), 1) if "cells[2] = 1;" in line]
    if len(matches) != 1:
        raise ValueError("The heap boundary scenario needs exactly one reviewed write anchor")
    return dict(expected, generated_line=expected["line_start"], line_start=matches[0],
                line_end=matches[0], anchor_review="heap write before cleanup")


def observe(groups, expected, actual, status):
    for group in groups:
        group["generated"] += 1
        group[expected["status"]] += 1
        group["failed" if status == "error" else "completed"] += 1
    if status == "error":
        return None, None, None
    findings = actual["findings"]
    outcome = match_case(expected, findings)
    same_type = [item for item in findings if expected["cwe"] and item["cwe"] == expected["cwe"]]
    nearest = min(same_type, key=lambda item: abs(item["start"] - expected["line_start"])) if same_type else None
    severity = findings[outcome["matched"]]["severity"] if outcome["matched"] is not None else None
    for group in groups:
        group["duplicate_merges"] += actual["duplicate_merges"]
        if outcome["case"] == "ambiguous":
            continue
        group["case_" + outcome["case"]] += 1
        for key in ("tp", "fp", "fn"):
            group["finding_" + key] += outcome[key]
        if expected["status"] == "vulnerable" and nearest:
            group["line_measured"] += 1
            group["line_agrees"] += outcome["matched"] is not None
            group["line_start_agrees"] += nearest["start"] == expected["line_start"]
        if severity:
            group["severity_measured"] += 1
            group["severity_agrees"] += severity == expected["severity"]
    return outcome, nearest, severity


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output
    corpus = output / "sources"
    corpus.mkdir(parents=True, exist_ok=True)
    overall, languages, categories, splits = Counter(), defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    families, all_categories = defaultdict(Counter), defaultdict(Counter)
    hashes, shapes, family_splits = set(), set(), {}
    performance = []
    errors = Counter()
    repeat_results, configs = {}, {}
    observed_rules, observed_checks = defaultdict(Counter), defaultdict(Counter)
    earliest_start, latest_update = float("inf"), 0
    with ExitStack() as streams:
        expected_file = streams.enter_context((output / "ground-truth.jsonl").open("w", encoding="utf-8"))
        actual_file = streams.enter_context((output / "analyzer-findings.jsonl").open("w", encoding="utf-8"))
        cases = writer(streams, output / "all-test-cases.csv", [
            "id", "language", "split", "family", "category", "description", "method", "flow_variant",
            "control_variant", "source_sha256", "structure_sha256", "expected_status", "expected_cwe",
            "expected_severity", "expected_line_start", "expected_line_end", "execution_status", "case_result",
            "finding_tp", "finding_fp", "finding_fn", "duplicate_merges", "elapsed_ms", "lines", "source_bundle",
        ])
        fps = writer(streams, output / "false-positives.csv", [
            "id", "language", "split", "family", "expected_status", "rule", "cwe", "start", "end", "severity",
        ])
        fns = writer(streams, output / "false-negatives.csv", [
            "id", "language", "split", "family", "category", "expected_cwe", "expected_line", "nearest_matching_cwe_line",
        ])
        severity_table = writer(streams, output / "severity-analysis.csv", [
            "id", "language", "family", "expected_severity", "observed_severity", "verdict",
        ])
        line_table = writer(streams, output / "line-accuracy.csv", [
            "id", "language", "family", "expected_start", "expected_end", "nearest_same_cwe_start",
            "nearest_same_cwe_end", "verdict",
        ])
        failures = writer(streams, output / "execution-errors.csv", ["id", "language", "family", "error"])
        for language in SCENARIOS:
            source_name = f"sources/{language}.jsonl.gz"
            path = args.work / f"{language}.sqlite"
            earliest_start = min(earliest_start, path.stat().st_ctime)
            progress_path = args.work / f"{language}-progress.json"
            latest_update = max(latest_update, progress_path.stat().st_mtime)
            with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as store, gzip.open(
                output / source_name, "wt", encoding="utf-8", compresslevel=5,
            ) as source_bundle:
                metadata = dict(store.execute("SELECT name,value FROM metadata"))
                stats = json.loads(metadata["usage"])
                config = json.loads(metadata["configuration"])
                configs[language] = config
                repeats = json.loads(metadata["consistency"])
                repeat_results[language] = {"compared": len(repeats), "matched": sum(repeats.values()),
                                            "inconsistent_ids": [key for key, value in repeats.items() if not value]}
                loc_sum, processed = 0, 0
                for row in store.execute("SELECT * FROM cases ORDER BY id"):
                    identifier, source, structural, hashed, expected_json, actual_json, status, elapsed, loc = row
                    expected, actual = review_expected(json.loads(expected_json), source), json.loads(actual_json)
                    loc_sum += loc
                    processed += 1
                    if structural in shapes or hashed in hashes:
                        raise ValueError("Duplicate dataset case")
                    shapes.add(structural)
                    hashes.add(hashed)
                    family_key = (language, expected["family"])
                    if family_splits.setdefault(family_key, expected["split"]) != expected["split"]:
                        raise ValueError("Scenario family appears across multiple splits")
                    groups = [
                        overall, languages[language], categories[(language, expected["category"])],
                        splits[expected["split"]], families[(language, expected["family"])],
                        all_categories[expected["category"]],
                    ]
                    observed_rules[language].update(finding["rule"] for finding in actual["findings"])
                    observed_checks[language].update(actual["checks"])
                    outcome, nearest, severity = observe(groups, expected, actual, status)
                    source_bundle.write(dump({"id": identifier, "extension": expected["extension"], "source": source}) + "\n")
                    expected_file.write(dump(expected) + "\n")
                    actual_file.write(dump(dict(actual, id=identifier, elapsed_ms=round(elapsed, 3), status=status)) + "\n")
                    counts = [outcome[key] if outcome else "" for key in ("tp", "fp", "fn")]
                    cases([
                        identifier, language, expected["split"], expected["family"], expected["category"],
                        expected["description"], expected["method"], expected["flow_variant"], expected["control_variant"],
                        hashed, structural, expected["status"], expected["cwe"], expected["severity"], expected["line_start"],
                        expected["line_end"], status, outcome["case"] if outcome else "error", *counts,
                        actual["duplicate_merges"], round(elapsed, 3), loc, source_name,
                    ])
                    if status == "error":
                        errors[actual["error"]] += 1
                        failures([identifier, language, expected["family"], actual["error"]])
                        continue
                    if expected["status"] == "vulnerable":
                        line_table([identifier, language, expected["family"], expected["line_start"], expected["line_end"],
                                    nearest["start"] if nearest else None, nearest["end"] if nearest else None,
                                    "match" if outcome["matched"] is not None else "wrong_line" if nearest else "no_same_cwe"])
                        severity_table([identifier, language, expected["family"], expected["severity"], severity,
                                        "match" if severity == expected["severity"] else "mismatch" if severity else "unmatched"])
                    if outcome["case"] == "ambiguous":
                        continue
                    if outcome["fn"]:
                        fns([identifier, language, expected["split"], expected["family"], expected["category"],
                             expected["cwe"], expected["line_start"], nearest["start"] if nearest else None])
                    for index, finding in enumerate(actual["findings"]):
                        if index != outcome["matched"]:
                            fps([identifier, language, expected["split"], expected["family"], expected["status"],
                                 finding["rule"], finding["cwe"], finding["start"], finding["end"], finding["severity"]])
                performance.append({
                    "scope": language, "processed": processed, "lines": loc_sum, **stats,
                    "cases_per_second": ratio(processed, stats["wall_seconds"]),
                    "lines_per_second": ratio(loc_sum, stats["wall_seconds"]),
                    "mean_cpu_core_load": ratio(stats["parent_cpu_seconds"] + stats["node_cpu_seconds"], stats["wall_seconds"]),
                    "failed": languages[language]["failed"], "remaining": config["count"] - processed,
                })
    language_rows = [{"language": key, **summarize(value)} for key, value in languages.items()]
    category_rows = [{"language": key[0], "category": key[1], **summarize(value)} for key, value in sorted(categories.items())]
    overall_stats = summarize(overall)
    split_stats = {key: summarize(value) for key, value in splits.items()}
    wall = latest_update - earliest_start
    loc = sum(entry["lines"] for entry in performance)
    cpu = sum(entry["parent_cpu_seconds"] + entry["node_cpu_seconds"] for entry in performance)
    performance.append(dict(scope="parallel_corpus", processed=len(hashes), lines=loc, wall_seconds=round(wall, 3),
                            cases_per_second=ratio(len(hashes), wall), lines_per_second=ratio(loc, wall),
                            mean_cpu_core_load=ratio(cpu, wall), failed=overall["failed"],
                            remaining=sum(entry["remaining"] for entry in performance)))
    table(output / "language-wise-results.csv", language_rows)
    table(output / "vulnerability-wise-results.csv", [
        {"language": "all", "category": key, **summarize(values)} for key, values in sorted(all_categories.items())
    ] + category_rows)
    table(output / "family-wise-results.csv", [
        {"language": language, "family": family, "split": family_splits[(language, family)], **summarize(values)}
        for (language, family), values in sorted(families.items())
    ])
    table(output / "accuracy-results.csv", [{"scope": "all", **overall_stats}] + [
        {"scope": split_name, **values} for split_name, values in split_stats.items()
    ])
    table(output / "performance-results.csv", performance)
    manifest = {
        "schema_version": 1, "unique_sources": len(hashes), "unique_structure_signatures": len(shapes),
        "scope": "existing custom analyzers in process or persistent Node process",
        "configurations": configs, "family_splits": [
            {"language": key[0], "family": key[1], "split": split} for key, split in sorted(family_splits.items())
        ], "splits": split_stats, "errors": dict(errors), "repeatability": repeat_results,
        "observed_performance": performance,
        "structural_uniqueness": "Python AST without coordinates; token sequences without comments or whitespace in JS/Java/C/C++",
    }
    (output / "dataset-manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (output / "scanner-coverage.json").write_text(json.dumps({
        "rules_with_reported_findings": observed_rules, "check_groups_reported": observed_checks,
        "note": "A rule with no findings may still have run. These engines do not expose per-rule invocation telemetry.",
    }, indent=2), encoding="utf-8")
    dashboard = {
        "schemaVersion": 1, "name": "Round 5 direct-engine benchmark", "planned": sum(item["count"] for item in configs.values()),
        "metrics": overall_stats, "languages": language_rows, "categories": category_rows,
    }
    (output / "dashboard-summary.json").write_text(json.dumps(dashboard, indent=2), encoding="utf-8")
    print(dump(overall_stats))


if __name__ == "__main__":
    main()
