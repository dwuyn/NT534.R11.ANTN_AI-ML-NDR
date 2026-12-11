"""Re-materialize the CIC Friday bot report runs as one run per bot.

The prepared corpus used to slice the Friday capture into one-hour blocks and
label each block with a single bot; several bots were online at once, so the
slices duplicated traffic and missed most log types outside the first hour.
This command rebuilds the five merged runs from the raw Friday Zeek replay via
``prepare_lab_runs`` so every log type covers the run interval exactly.
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ndr.contracts import GroundTruthRun  # noqa: E402
from ndr.lab import prepare_lab_runs  # noqa: E402


def merged_manifests(runs_dir: Path) -> list[GroundTruthRun]:
    by_source: dict[str, list[tuple[GroundTruthRun, Path]]] = defaultdict(list)
    for run_dir in sorted(runs_dir.glob("cic-bot-*")):
        manifest = run_dir / "run.json"
        if manifest.is_file():
            run = GroundTruthRun.model_validate_json(manifest.read_text(encoding="utf-8"))
            by_source[run.attacker_ip or ""].append((run, run_dir))
    merged: list[GroundTruthRun] = []
    for source, entries in sorted(by_source.items()):
        entries.sort(key=lambda item: item[0].start_ts)
        first_run, _ = entries[0]
        merged.append(
            first_run.model_copy(
                update={
                    "start_ts": min(run.start_ts for run, _ in entries),
                    "end_ts": max(run.end_ts for run, _ in entries),
                }
            )
        )
    return merged


def rematerialize(runs_dir: Path, raw_root: Path) -> list[str]:
    runs = merged_manifests(runs_dir)
    with tempfile.TemporaryDirectory(prefix="cic-bots-") as tmp:
        prepared = Path(tmp) / "runs"
        prepare_lab_runs([raw_root], runs, prepared)
        for run_dir in sorted(runs_dir.glob("cic-bot-*")):
            shutil.rmtree(run_dir)
        for run in runs:
            shutil.move(str(prepared / run.run_id), str(runs_dir / run.run_id))
    return [run.run_id for run in runs]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=Path, default=Path("data/runs-v3/d5"))
    parser.add_argument("--raw", type=Path, default=Path("data/datasets/cic-ids-2017/raw/friday"))
    args = parser.parse_args()
    ids = rematerialize(args.runs, args.raw)
    print(json.dumps({"merged": ids}, indent=2))


if __name__ == "__main__":
    main()
