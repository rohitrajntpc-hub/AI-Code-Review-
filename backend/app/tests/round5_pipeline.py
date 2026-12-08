"""Run a stratified corpus sample through the full, isolated reviewer worker."""

import argparse
import csv
import json
import sqlite3
import subprocess
from collections import Counter
from pathlib import Path

from app.tests.round5_corpus import SCENARIOS, SPLITS
from app.tests.round5_export import review_expected, summarize
from app.tests.round5_runner import ROOT, match_case

WORKER = """
import json
from time import perf_counter
from app.core.config import get_settings
from app.services.reviews import static
from app.services.scoring import score_findings

settings = get_settings()
for case in sample:
    started = perf_counter()
    result = static(settings, case["language"], case["source"], "case." + case["extension"])
    scored = score_findings(result.findings, result, language=case["language"])
    print(json.dumps({
        "id": case["id"], "coverage": scored["security_coverage"]["status"],
        "analyzers": [state.model_dump() for state in result.analyzers],
        "duplicates_merged": scored["scoring"]["duplicates_merged"],
        "milliseconds": round((perf_counter()-started)*1000, 2),
        "findings": [
            {"rule": item.rule_id, "tool": item.tool, "severity": item.severity,
             "cwe": item.security.cwe if item.security else None, "start": item.line_start, "end": item.line_end}
            for item in scored["findings"] if item.category == "security"
        ],
    }), flush=True)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--compose-dir", type=Path, default=ROOT)
    parser.add_argument("--per-stratum", type=int, default=1)
    args = parser.parse_args()
    if args.per_stratum < 1:
        parser.error("The stratum sample size must be positive.")
    entries, direct_comparison, skipped_strata = [], {}, []
    for language in SCENARIOS:
        path = args.work / f"{language}.sqlite"
        with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True) as db:
            for split in SPLITS:
                for label in ("secure", "vulnerable"):
                    rows = db.execute("""
                        SELECT source,expected,actual FROM cases
                        WHERE json_extract(expected,'$.split')=?
                        ORDER BY id
                    """, (split,))
                    selected = 0
                    for source, expected, actual in rows:
                        case = dict(review_expected(json.loads(expected), source), source=source)
                        if case["status"] != label:
                            continue
                        direct_comparison[case["id"]] = json.loads(actual)
                        entries.append(case)
                        selected += 1
                        if selected == args.per_stratum:
                            break
                    if selected != args.per_stratum:
                        skipped_strata.append({"language": language, "split": split, "label": label, "selected": selected})
    args.output.mkdir(parents=True, exist_ok=True)
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "backend", "python", "-"],
        cwd=args.compose_dir, input=("sample = " + repr(entries) + "\n" + WORKER).encode(),
        stdout=subprocess.PIPE, check=True, timeout=900,
    )
    observations = {row["id"]: row for line in result.stdout.splitlines() if (row := json.loads(line))}
    if set(observations) != set(direct_comparison):
        raise ValueError("Missing case results in worker output")
    count, agreement = Counter(), 0
    with (args.output / "full-pipeline-sample.jsonl").open("w", encoding="utf-8") as details, (
        args.output / "full-pipeline-sample.csv"
    ).open("w", encoding="utf-8", newline="") as stream:
        out = csv.writer(stream)
        out.writerow(["id", "language", "split", "expected", "coverage", "milliseconds", "case_outcome",
                      "finding_tp", "finding_fp", "finding_fn", "duplicates_merged", "direct_case_agrees"])
        for case in entries:
            entry = observations[case["id"]]
            direct = direct_comparison[case["id"]]
            details.write(json.dumps(dict(entry, ground_truth={key: value for key, value in case.items() if key != "source"})) + "\n")
            count["generated"] += 1
            count[case["status"]] += 1
            if entry["coverage"] not in {"complete_with_findings", "complete_no_findings"}:
                count["failed"] += 1
                out.writerow([case["id"], case["language"], case["split"], case["status"], entry["coverage"],
                              entry["milliseconds"], "incomplete"])
                continue
            count["completed"] += 1
            match = match_case(case, entry["findings"])
            agree = match["case"] == match_case(case, direct["findings"])["case"] and not direct["error"]
            agreement += agree
            count["case_" + match["case"]] += 1
            for key in ("tp", "fp", "fn"):
                count["finding_" + key] += match[key]
            out.writerow([case["id"], case["language"], case["split"], case["status"], entry["coverage"],
                          entry["milliseconds"], match["case"], match["tp"], match["fp"], match["fn"],
                          entry["duplicates_merged"], bool(agree)])
    summary = dict(summarize(count), direct_case_agreement=agreement, skipped_strata=skipped_strata)
    (args.output / "full-pipeline-summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
