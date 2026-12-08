"""Pass original benchmark files as text to the local Compose analyzer."""

import argparse
import json
import subprocess
from pathlib import Path
from zipfile import ZipFile

WORKER = """
import json
from app.core.config import get_settings
from app.services.reviews import static
from app.services.scoring import distinct_findings

settings = get_settings()
for filename, source in sources.items():
    language = filename.split("_", 1)[0]
    result = static(settings, language, source, filename)
    if (any(engine.status != "completed" for engine in result.analyzers)
            or result.syntax_valid is False or result.truncated_findings or result.engine_limits_hit):
        raise RuntimeError(f"Incomplete benchmark scan: {filename}")
    findings = [
        {"rule": item.rule_id, "line": item.line_start,
         "aliases": [rule.split(":", 1)[-1] for rule in item.corroborating_rules],
         "evidence": item.security.status if item.security else None}
        for item in distinct_findings(result.findings) if item.category == "security"
    ]
    print(json.dumps({"file": filename, "findings": findings}), flush=True)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    truth = json.loads(Path(__file__).with_name("original-ground-truth.json").read_text(encoding="utf-8"))
    sources = {}
    with ZipFile(args.archive) as archive:
        for name in sorted(truth):
            label = "vulnerable" if "_vulnerable." in name else "secure"
            item = archive.getinfo(f"ai_code_reviewer_dangerous_benchmarks/{label}/{name}")
            if item.file_size > 12_000:
                raise ValueError(f"Unexpected benchmark source size: {name}")
            sources[name] = archive.read(item).decode("utf-8")
    root = Path(__file__).resolve().parents[2]
    subprocess.run(
        ["docker", "compose", "exec", "-T", "backend", "python", "-"],
        input=("sources = " + repr(sources) + "\n" + WORKER).encode("utf-8"), cwd=root, check=True, timeout=240,
    )


if __name__ == "__main__":
    main()
