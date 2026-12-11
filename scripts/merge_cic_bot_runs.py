"""Merge the per-hour CIC bot runs into one report run per bot.

The prepared corpus used to slice the Friday capture into one-hour blocks and
label each block with a single bot. Several bots were online at once, so those
slices duplicated the same traffic and charged other bots' C2 traffic as
unmatched alerts. This one-time migration rewrites the existing prepared
corpus to one run per bot, matching ``ndr.datasets._bot_runs``; future
``ndr dataset-prep`` runs produce this shape directly.
"""
from __future__ import annotations

import json
import shutil
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ndr.contracts import GroundTruthRun  # noqa: E402


def merge_bot_runs(root: Path) -> list[str]:
    merged: list[str] = []
    by_source: dict[str, list[tuple[GroundTruthRun, Path]]] = defaultdict(list)
    for run_dir in sorted(root.glob("cic-bot-*")):
        manifest = run_dir / "run.json"
        if not manifest.is_file():
            continue
        run = GroundTruthRun.model_validate_json(manifest.read_text(encoding="utf-8"))
        by_source[run.attacker_ip or ""].append((run, run_dir))
    for source, entries in sorted(by_source.items()):
        if len(entries) == 1:
            continue
        entries.sort(key=lambda item: item[0].start_ts)
        target_run, target_dir = entries[0]
        rows: dict[str, str] = {}
        for _, run_dir in entries:
            for line in (run_dir / "conn.jsonl").read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                uid = json.loads(line)["uid"]
                rows.setdefault(uid, line)
        ordered = sorted(rows.values(), key=lambda line: json.loads(line)["ts"])
        (target_dir / "conn.jsonl").write_text("\n".join(ordered) + "\n", encoding="utf-8")
        start = min(run.start_ts for run, _ in entries)
        end = max(run.end_ts for run, _ in entries)
        updated = target_run.model_copy(update={"start_ts": start, "end_ts": end})
        (target_dir / "run.json").write_text(
            updated.model_dump_json(indent=2), encoding="utf-8"
        )
        for _, run_dir in entries[1:]:
            shutil.rmtree(run_dir)
        merged.append(target_dir.name)
        print(f"{source}: {len(entries)} runs -> {target_dir.name} ({len(rows)} rows)")
    return merged


if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/runs-v3/d5")
    print("merged", merge_bot_runs(root))
