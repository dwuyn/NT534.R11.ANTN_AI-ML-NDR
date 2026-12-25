"""Leave-one-variant-out check of the round 2 recipe (development data only).

Recipe: no look-back features, every archived attack both as recorded and mixed
into fit-block traffic of the same client, fit blocks as extra benign.
Each row hides one attack technique from training and then has to detect it.

Reads the finished campaign (``result-v5``) and the frozen source comparison;
the row ``public+pve hidden=-`` is the pair of bundles that runs live.
"""

import json
import shutil
import sys
import tempfile
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import numpy as np

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))

from compare_d2_d3 import _runs

from ndr import recalibrate, two_component
from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.calibration import BenignCalibrator
from ndr.lab import train_lab_detector
from ndr.splits import RunSplit
from ndr.stream.ml_alerts import build_ml_alerts
from ndr.two_component import score_two_component, snapshots_for_run

HERE = REPO / "data" / "pve-d2d3-campaign"
RUNS = HERE / "result-v5" / "runs"
OUT = HERE / "mixed-v5"
FAMILIES = ("conn", "ssh", "ftp")
EPOCH_STEP = 30 * 86400.0

info = json.loads((HERE / "result-v5" / "result.json").read_text())
split = json.loads((REPO / "data/d2-d3-source-comparison/split.json").read_text())
adapt = [*info["fit_blocks"], *info["calibration_blocks"]]
everything = [*adapt, *info["report_blocks"]]


def previous(name):
    net = name.partition("-n")[2] or "0"
    older = [b for b in everything if (b.partition("-n")[2] or "0") == net and b < name]
    return older[-1] if older else None


def record(path):
    return GroundTruthRun.model_validate_json((path / "run.json").read_text())


def rows(path, family):
    file = path / f"{family}.jsonl"
    return [json.loads(line) for line in file.open()] if file.is_file() else []


def shifted(moment, seconds):
    return datetime.fromtimestamp(moment.timestamp() + seconds, UTC)


def build(dest, block, attack=None, offset=0.0, epoch=0.0):
    """Previous block + block (+ one attack); returns the attack interval."""
    dest.mkdir(parents=True)
    old, new = RUNS / previous(block), RUNS / block
    begin = record(new).start_ts.timestamp()
    move = begin + offset - attack.record.start_ts.timestamp() if attack else 0.0
    for family in FAMILIES:
        merged = [
            {**row, "uid": prefix + row["uid"], "ts": row["ts"] + epoch}
            for prefix, part in (("a", old), ("b", new))
            for row in rows(part, family)
        ]
        if attack:
            merged += [
                {**row, "uid": "x" + row["uid"], "ts": row["ts"] + move + epoch}
                for row in rows(attack.path, family)
                if row.get("id.orig_h", row.get("id", {}).get("orig_h"))
                == attack.record.attacker_ip
            ]
        merged.sort(key=lambda row: row["ts"])
        (dest / f"{family}.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in merged)
        )
    if attack:
        run = attack.record.model_copy(
            update={
                "run_id": dest.name,
                "start_ts": shifted(attack.record.start_ts, move + epoch),
                "end_ts": shifted(attack.record.end_ts, move + epoch),
            }
        )
    else:
        run = record(new).model_copy(
            update={
                "run_id": dest.name,
                "start_ts": shifted(record(old).start_ts, epoch),
                "end_ts": shifted(record(new).end_ts, epoch),
            }
        )
    (dest / "run.json").write_text(run.model_dump_json())
    return run


with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    joined = {}
    for name in everything:
        if previous(name):
            build(tmp / "benign" / name, name)
            joined[RUNS / name] = tmp / "benign" / name
    usable = [RUNS / name for name in adapt if RUNS / name in joined]

    def with_history(detector, model, run_dir, metadata, **options):
        start = record(run_dir).start_ts
        found = snapshots_for_run(detector, model, joined[run_dir], metadata, **options)
        return [s for s in found if s.window.start >= start]

    recalibrate.snapshots_for_run = with_history

    fit = [b for b in info["fit_blocks"] if previous(b)]
    hosts = info["calibration_blocks"][-4:]
    train_spliced, dev, attacks = {}, {}, {}
    for detector in ("D2", "D3"):
        known = [
            r
            for r in _runs(
                [Path(p) for p in split[detector]["train"]["pve_only"]], detector
            )
            if r.record.kind == "attack"
        ]
        report = known + [
            r
            for r in _runs(
                [Path(p) for p in split[detector]["report"]["PVE"]], detector
            )
            if r.record.kind == "attack"
        ]
        attacks[detector] = report
        train_spliced[detector] = []
        for i, run in enumerate(report):
            for k in range(2):
                n = 2 * i + k
                dest = tmp / "train" / f"{detector}-{n:03}"
                # Own epoch each: labels match by source and time across runs.
                build(
                    dest,
                    fit[n % len(fit)],
                    run,
                    2400.0 * (1 + n % 7),
                    (n + 1) * EPOCH_STEP,
                )
                train_spliced[detector].append((run.record.variant, dest))
        dev[detector] = []
        for i, run in enumerate(report):
            for k, offset in enumerate((2 * 3600.0, 4.5 * 3600.0)):
                dest = tmp / "dev" / f"{detector}-{i:02}-{k}"
                placed = build(dest, hosts[(i + 2 * k) % 4], run, offset)
                dev[detector].append((placed, dest))

    shutil.rmtree(OUT, ignore_errors=True)
    calibration = [RUNS / b for b in info["calibration_blocks"]]
    fit_runs = [RUNS / b for b in info["fit_blocks"]]
    summary = {}
    for detector in ("D2", "D3"):
        two_component._ML_ONLY_EXCLUDED_FEATURES[detector] |= {
            f for f in two_component.detector_features(detector) if f.startswith("lw")
        }
        archived = {
            k: [Path(p) for p in v] for k, v in split[detector]["train"].items()
        }
        benign = [p for p in archived["pve_only"] if record(p).kind == "benign"]
        variants = sorted({r.record.variant for r in attacks[detector]})
        for source, public in (("pve", []), ("public+pve", archived["public_only"])):
            for hidden in (*variants, None):
                name = f"{source}/{hidden or 'all'}"
                base = OUT / "base" / detector / name
                target = OUT / "calibrated" / detector / name
                for path in (base, target):
                    path.parent.mkdir(parents=True, exist_ok=True)
                train = [
                    *public,
                    *benign,
                    *fit_runs,
                    *(r.path for r in attacks[detector] if r.record.variant != hidden),
                    *(d for v, d in train_spliced[detector] if v != hidden),
                ]
                train_lab_detector(
                    detector,
                    RunSplit(train=train, calibration=calibration, report=[]),
                    base,
                    ml_only=True,
                )
                recalibrate.recalibrate_model(
                    base, usable, target, fp_budget_per_day=1.0
                )
                meta = ModelMetadata.model_validate_json(
                    (target / "metadata.json").read_text()
                )
                caught, total = Counter(), Counter()
                for run, path in dev[detector]:
                    if hidden and run.variant != hidden:
                        continue
                    events = score_two_component(
                        target, snapshots_for_run(detector, target, path, meta)
                    )
                    total[run.variant] += 1
                    caught[run.variant] += any(
                        e.is_alert
                        and e.entity.src_ip == run.attacker_ip
                        and e.window.start < run.end_ts
                        and e.window.end > run.start_ts
                        for e in events
                    )
                fp = 0
                for b in info["report_blocks"]:
                    events = score_two_component(
                        target, with_history(detector, target, RUNS / b, meta)
                    )
                    fp += len(build_ml_alerts([e for e in events if e.is_alert]))
                top = np.sort(
                    BenignCalibrator.load(target / "calibration_supervised.npz").benign
                )[-2:].round(4)
                detail = {v: f"{caught[v]}/{n}" for v, n in sorted(total.items())}
                summary[f"{detector} {name}"] = {"recall": detail, "fp_3_days": fp}
                print(
                    f"{detector} {source:10s} hidden={hidden or '-':18s}",
                    detail,
                    f"FP {fp}/3 days, benign max {top}",
                    flush=True,
                )
    (HERE / "mixed-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
