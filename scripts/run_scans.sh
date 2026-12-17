#!/usr/bin/env bash
# Run Semgrep (public registry packs) and CodeQL (stock Python suites) over testbed/
# and write one SARIF file per ruleset/suite into results/.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p results
rm -f results/*.sarif
# Tool progress goes to a log; the only thing printed is the scorecard table.
LOG=results/scan.log
: > "$LOG"
trap 'echo "scan failed - see $LOG" >&2' ERR

# --- Semgrep: one run per public pack, so each column in the scorecard is one ruleset
SEMGREP_PACKS=(p/python p/security-audit p/bandit p/secrets p/default)
for pack in "${SEMGREP_PACKS[@]}"; do
  name="semgrep-${pack#p/}"
  semgrep scan --metrics=off --quiet --disable-version-check \
    --config "$pack" --sarif -o "results/$name.sarif" testbed >>"$LOG" 2>&1
done

# --- CodeQL: build the database once, then analyze with each stock suite
DB=results/codeql-db
rm -rf "$DB"
codeql database create "$DB" --language=python --source-root=testbed --overwrite >>"$LOG" 2>&1
CODEQL_SUITES=(
  python-code-scanning          # what GitHub default setup runs
  python-security-extended
  python-security-and-quality
  python-security-experimental
)
for suite in "${CODEQL_SUITES[@]}"; do
  codeql database analyze "$DB" "codeql/python-queries:codeql-suites/$suite.qls" \
    --format=sarif-latest --output="results/codeql-${suite#python-}.sarif" --threads=0 >>"$LOG" 2>&1
done

python3 scripts/score.py
