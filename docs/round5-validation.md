# Round 5 benchmark

The framework evaluates the same static analyzer modules used by the isolated reviewer. It parses generated source without running the submitted programs. The large corpus uses direct in-process Python, C, C++ and Java analyzers, and a persistent Node process for the JavaScript analyzer. A separate stratified sample exercises production orchestration and external scanners through the running Docker worker.

## Run the suites

Install the normal backend development dependencies and run the following from the project root to install the analyzer's pinned JavaScript parser.

    npm ci --prefix backend/analyzer-config --ignore-scripts

From the backend directory, run the following command once for each language key: python, javascript, java, cpp and c. Start the commands in parallel if CPU and memory permit. The work directory belongs outside the application and may contain large SQLite files.

    python -m app.tests.round5_runner --work ../../round5-work --language python --count 50400 --seed 505

Resume a run with the same command. The runner validates the analyzer and generator fingerprints and skips IDs already committed. If another Windows process locks a progress JSON file during replacement, the database checkpoint can still be resumed.

After the five runs, export the tables, every case's scanner response, and the compressed source files.

    python -m app.tests.round5_export --work ../../round5-work --output ../../outputs/round-5

## Critical hardening run

Add the hardening flag and use a new SQLite work directory for a separate 210,000-case run. This selects a different control-input range and adds native heap-read and credential-output pairs. Run the command for each of the five languages.

    python -m app.tests.round5_runner --work ../../critical-work --language cpp --count 42000 --seed 505 --repeats 101 --hardening

The native rules track local literal array capacities, known-null pointers, repeated direct releases, and selected INT_MAX and INT_MIN arithmetic. They lose facts on rebinding and conservative control boundaries. Cross-function aliasing, allocator contracts, and general arithmetic ranges still require additional analysis.

With the existing Docker service running, use the generated cases for the separate full-worker sample.

    python -m app.tests.round5_pipeline --work ../../round5-work --output ../../outputs/round-5 --compose-dir ..

## Progress snapshot

During a run, the progress command can publish a JSON snapshot to a scratch file for inspection.

    python -m app.tests.round5_progress --work ../../round5-work --output ../../round5-progress.json --interval 15

The export produces dashboard-summary.json with the final aggregate results in the report folder.

## How results are scored

Ground truth is specified in scenario data before scanning. Test cases vary the source expression, control structure and allowed input ranges. One family belongs to one split, and duplicate source files and normalized source signatures are rejected. Python signatures are derived from ASTs. The other languages use token signatures. A finite set of authored scenario families generates the large corpus. The evaluation split is a family holdout for a frozen analyzer, with no external blind curator.

A finding-level hit must match both the expected CWE and source region. Case-level accuracy asks whether a secure or vulnerable case produced any security alert. Wrongly classified or mislocated findings can therefore count as a detection at case level and still miss at finding level. Ambiguous cases and failed scans are excluded from strict metric denominators and enumerated. The report defines the scope of every metric and lists the scanner features the single-file corpus cannot measure.
