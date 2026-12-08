"""Build a dashboard snapshot from durable checkpoints without touching the runners."""

import argparse
import json
import sqlite3
import time
from collections import Counter
from pathlib import Path

from app.tests.round5_corpus import SCENARIOS


def snapshot(directory, target, per_language):
    languages, total = [], Counter()
    for language in SCENARIOS:
        path = directory / f"{language}.sqlite"
        values = Counter()
        if path.is_file():
            with sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=10) as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='cases'").fetchone():
                    for run_status, label, count in db.execute("""
                        SELECT status,json_extract(expected,'$.status'),count(*) FROM cases GROUP BY 1,2
                    """):
                        values["generated"] += count
                        values["completed" if run_status == "completed" else "failed"] += count
                        values[label] += count
        total.update(values)
        languages.append(dict(values, language=language))
    body = json.dumps({"schemaVersion": 1, "name": "Round 5 execution in progress",
                       "planned": per_language * len(SCENARIOS), "metrics": total,
                       "languages": languages, "categories": []}, indent=2)
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(".tmp")
    temp.write_text(body, encoding="utf-8")
    temp.replace(target)
    return total["generated"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--count", type=int, default=50_400)
    parser.add_argument("--interval", type=int, default=0, help="Refresh seconds for a live snapshot, or zero for one write")
    args = parser.parse_args()
    while snapshot(args.work, args.output, args.count) < args.count * len(SCENARIOS) and args.interval > 0:
        time.sleep(args.interval)
