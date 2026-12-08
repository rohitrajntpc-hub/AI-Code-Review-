"""Score normalized JSONL output against the archived benchmark's labels."""

import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from app.tests.five_language_benchmark import metrics

LANGUAGES = {"c": "C", "cpp": "C++", "java": "Java", "javascript": "JavaScript", "python": "Python"}


def score(path, truth):
    observations = {}
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        item = json.loads(line)
        if item["file"] in observations:
            raise ValueError("Duplicate file in benchmark observations")
        observations[item["file"]] = item["findings"]
    if observations.keys() != truth.keys():
        raise ValueError("Every archived benchmark file must be scanned exactly once")
    languages = defaultdict(Counter)
    rules = defaultdict(Counter)
    unknown = []
    false_positives = []
    false_negatives = []
    for name, expected in truth.items():
        language, label = name.split("_", 1)
        findings = observations[name]
        counts = languages[language]
        if label.startswith("secure."):
            counts["tn_files"] += int(not findings)
            counts["fp"] += len(findings)
            for item in findings:
                rules[f"{language}/{item['rule']}"]["fp"] += 1
                false_positives.append({"file": name, **item})
            continue
        remaining = set(range(len(findings)))
        for target in expected:
            matched = {
                index for index in remaining
                if findings[index]["line"] in target["lines"]
                and set(target["rules"]).intersection([findings[index]["rule"], *findings[index]["aliases"]])
            }
            key = "tp" if matched else "fn"
            counts[key] += 1
            rules[f"{language}/{target['rules'][0]}"][key] += 1
            if not matched:
                false_negatives.append({"file": name, **target})
            # Some source labels intentionally group multiple sites of one issue.
            remaining -= matched
        unknown.extend({"file": name, **findings[index]} for index in sorted(remaining))

    def summary(counts):
        items = {key: counts[key] for key in ("tp", "fp", "fn", "tn_files")}
        return {**items, **metrics(items["tp"], items["fp"], items["fn"])}

    totals = sum(languages.values(), Counter())
    formatted = {key: summary(languages[key]) for key in LANGUAGES}
    macro = {}
    for key in ("precision", "recall", "f1"):
        scores = [result[key] for result in formatted.values() if result[key] is not None]
        macro[key] = sum(scores) / len(scores) if scores else None
    return {
        "languages": formatted, "rules": {key: summary(value) for key, value in sorted(rules.items())},
        "micro": summary(totals), "macro": macro, "additional_diagnostics": unknown,
        "false_positives_under_benchmark_labels": false_positives, "false_negatives": false_negatives,
    }


def percentage(value):
    return f"{value:.1%}" if value is not None else "—"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    truth = json.loads(Path(__file__).with_name("original-ground-truth.json").read_text(encoding="utf-8"))
    before, after = (score(path, truth) for path in (args.before, args.after))
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "benchmark_results.json").write_text(
        json.dumps({"before": before, "after": after}, indent=2) + "\n", encoding="utf-8",
    )
    columns = ("tp", "fp", "fn", "tn_files", "precision", "recall", "f1")
    with (args.output / "benchmark_results.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(("run", "scope", "name", *columns))
        for label, result in (("before", before), ("after", after)):
            for scope in ("languages", "rules"):
                for name, values in result[scope].items():
                    writer.writerow((label, scope, name, *(values[key] for key in columns)))
            for scope in ("micro", "macro"):
                writer.writerow((label, scope, "overall", *(result[scope].get(key) for key in columns)))
    table = [
        "# Original ten-file benchmark", "",
        "The archived labels define 38 targets. Java has seven targets and JavaScript nine. "
        "Secure-file security findings count as benchmark false positives. "
        "Additional vulnerable-file diagnostics are listed separately because the archive does not label every site. "
        "True negatives count secure files with zero security diagnostics.", "",
        "| Scope | TP before → after | FP before → after | FN before → after | Precision after | Recall after | F1 before → after |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name in (*LANGUAGES, "micro", "macro"):
        old, new = (before[name], after[name]) if name in {"micro", "macro"} else (
            before["languages"][name], after["languages"][name],
        )
        pairs = " | ".join(f"{old[key]} → {new[key]}" if key in old else "—" for key in ("tp", "fp", "fn"))
        table.append(f"| {LANGUAGES.get(name, name.title())} | {pairs} | {percentage(new['precision'])} | "
                     f"{percentage(new['recall'])} | {percentage(old['f1'])} → {percentage(new['f1'])} |")
    (args.output / "benchmark_summary.md").write_text("\n".join(table) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
