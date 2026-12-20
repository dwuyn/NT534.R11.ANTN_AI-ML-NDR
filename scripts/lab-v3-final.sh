#!/usr/bin/env bash
# Run the final lab-v3 pipeline once the collection corpus is closed.
#
#   scripts/lab-v3-final.sh [--dry-run] [--runs DIR] [--variants FILE] [--models DIR]
#       [--train-days R] [--calibration-days R] [--report-days R]
#
# Steps: split-v3 -> lab-train -> lab-eval (default budget) -> lab-eval (matched).
# Heavy steps are expected to run under the memory guard used by the rest of the
# project:
#   /home/dwyn/Documents/proj/ndr-proj/.scratch/heavy bash -c 'ulimit -v 7000000; scripts/lab-v3-final.sh'
set -euo pipefail

runs=data/lab-v3
variants=configs/lab-v3-splits.json
models=models-lab-v3
dry_run=0
expected_days=(2026-12-12 2026-12-13 2026-12-14 2026-12-15 2026-12-16 2026-12-17 2026-12-18 2026-12-19 2026-12-20)
train_days=1-2,8
calibration_days=3-5,9
report_days=6-7

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) dry_run=1; shift ;;
        --runs) runs=$2; shift 2 ;;
        --variants) variants=$2; shift 2 ;;
        --models) models=$2; shift 2 ;;
        --train-days) train_days=$2; shift 2 ;;
        --calibration-days) calibration_days=$2; shift 2 ;;
        --report-days) report_days=$2; shift 2 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

run() {
    if [ "$dry_run" -eq 1 ]; then
        printf 'would run: %s\n' "$*"
    else
        printf 'run: %s\n' "$*"
        "$@"
    fi
}

# Preconditions: every collection day present, at least one attack run on each
# of the configured attack days, and the variant map readable.
[ -f "$variants" ] || { echo "missing variant map: $variants" >&2; exit 1; }
[ -d "$runs" ] || { echo "missing corpus: $runs" >&2; exit 1; }
missing=0
# Corpus layouts: flat (runs/<run-id>/run.json) or nested by day
# (runs/<day>/<run-id>/run.json). Every command below scans recursively.
for day in "${expected_days[@]}"; do
    n=0
    if [ -d "$runs/$day" ]; then
        n=$(find "$runs/$day" -name run.json -type f | wc -l)
    fi
    # Flat layout: runs/<run-id>/run.json with the day in the run dir name.
    flat=$(find "$runs" -mindepth 2 -maxdepth 2 -name run.json -type f -printf '%h\n' | awk -v d="$day" '
        { dir = $0; sub(/^.*\//, "", dir); if (index(dir, "-" d "-") > 0) count++ }
        END { print count + 0 }
    ')
    n=$((n + flat))
    echo "corpus day $day: $n runs"
    if [ "$n" -eq 0 ]; then
        echo "  WARNING: no runs for $day (daily job not finished?)" >&2
        missing=1
    fi
done
# Attack runs are the run dirs whose manifest kind is "attack".
attacks=$(find "$runs" -name run.json -type f -exec grep -lE '"kind"[[:space:]]*:[[:space:]]*"attack"' {} + 2>/dev/null | wc -l)
echo "attack runs: $attacks"
if [ "$attacks" -eq 0 ]; then
    echo "no attack runs in corpus; refusing to build a split" >&2
    exit 1
fi

run uv run ndr split-v3 --runs "$runs" --variants "$variants" --out "$runs/splits.json" \
    --train-days "$train_days" --calibration-days "$calibration_days" --report-days "$report_days"
run uv run ndr lab-train --runs "$runs" --splits "$runs/splits.json" --out "$models"
run uv run ndr lab-eval --runs "$runs" --models "$models" --splits "$variants" \
    --compare --out "$runs/eval/eval.json"
run uv run ndr lab-eval --runs "$runs" --models "$models" --splits "$variants" \
    --compare --match-budget --out "$runs/eval/eval-matched.json"

if [ "$dry_run" -eq 1 ]; then
    echo "dry run complete"
    exit 0
fi

python3 - "$models/MANIFEST.json" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1]))
for key, entry in sorted(manifest.get("models", {}).items()):
    status = entry.get("status", "trained")
    detail = entry.get("reason", entry.get("model", ""))
    print(f"{key:10s} {status:9s} {detail}")
PY
echo "eval:  $runs/eval/eval.json"
echo "match: $runs/eval/eval-matched.json"
if [ "$missing" -eq 1 ]; then
    echo "WARNING: some collection days had no runs; fill the audit only from complete days" >&2
fi
