"""Calibrate the D2/D3 bundle on another network, measure it, and promote it.

    calibrate_target.py --zeek /opt/ndr/zeek-archive \
        --benign 2027-01-02T00:00+07:00/2027-01-06T00:00+07:00 \
        --holdout 2027-01-06T00:00+07:00/2027-01-08T00:00+07:00 \
        --attacks attacks.csv --work /opt/ndr/calibration --out /opt/ndr/models-20270109

``--zeek`` is any tree holding JSON ``conn``, ``ssh`` and ``ftp`` logs, plain or
gzipped, such as a copy of ``/opt/zeek/logs`` with its dated directories.
``attacks.csv`` has the columns ``detector,source,start,end``.

The benign ranges refit the Isolation Forest and both score calibrations. The
holdout ranges give the false alerts and the attacks give the recall; neither
is used for fitting. A detector is promoted only when it stays within the
false-positive budget and detects every listed attack.
"""

import argparse
import csv
import gzip
import json
import shutil
import sys
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from promote_bundles import promote

from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.calibration import InsufficientBenignWindows
from ndr.lab import prepare_lab_runs
from ndr.recalibrate import recalibrate_model
from ndr.splits import observed_days
from ndr.stream.ml_alerts import build_ml_alerts
from ndr.two_component import score_two_component, snapshots_for_run

BUNDLE = Path(__file__).resolve().parents[1] / "deploy" / "bundles" / "round3"
DETECTORS = {"D2": ("scan", "port_scan"), "D3": ("brute", "brute_force")}
LOGS = ("conn", "ssh", "ftp")
#: The first third of the blocks refits the Isolation Forest, the rest calibrates.
BLOCK = timedelta(hours=6)
MIN_BLOCK = timedelta(hours=1)
#: One detection window on each side of an attack.
MARGIN = timedelta(minutes=5)

Range = tuple[datetime, datetime]


def parse_time(text: str) -> datetime:
    try:
        value = datetime.fromisoformat(text.strip())
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError(
            f"{text!r} has no time zone; write for example +07:00"
        )
    return value


def parse_range(text: str) -> Range:
    start, separator, end = text.partition("/")
    if not separator:
        raise argparse.ArgumentTypeError(f"{text!r} is not START/END")
    span = parse_time(start), parse_time(end)
    if span[0] >= span[1]:
        raise argparse.ArgumentTypeError(f"{text!r} ends before it starts")
    return span


def read_attacks(path: Path) -> list[GroundTruthRun]:
    runs = []
    with path.open(encoding="utf-8", newline="") as handle:
        for number, row in enumerate(csv.DictReader(handle), start=1):
            detector = row["detector"].strip()
            if detector not in DETECTORS:
                raise ValueError(f"{path}: row {number}: unknown detector {detector!r}")
            start, end = parse_range(f"{row['start']}/{row['end']}")
            runs.append(
                GroundTruthRun(
                    run_id=f"attack-{number:03d}",
                    scenario=DETECTORS[detector][1],
                    kind="attack",
                    variant="target",
                    start_ts=start - MARGIN,
                    end_ts=end + MARGIN,
                    attacker_ip=row["source"].strip(),
                    tool="manual",
                    expected_detection=[detector],
                )
            )
    if not runs:
        raise ValueError(f"{path}: no attacks listed")
    return runs


def benign_run(run_id: str, start: datetime, end: datetime) -> GroundTruthRun:
    return GroundTruthRun(
        run_id=run_id, scenario="benign", kind="benign", variant="target",
        start_ts=start, end_ts=end, tool="none",
    )


def benign_blocks(ranges: Iterable[Range]) -> list[GroundTruthRun]:
    blocks = []
    for start, end in sorted(ranges):
        while end - start >= MIN_BLOCK:
            stop = min(start + BLOCK, end)
            blocks.append(benign_run(f"benign-{len(blocks):03d}", start, stop))
            start = stop
    return blocks


def reject_overlaps(runs: Sequence[GroundTruthRun]) -> None:
    """Benign, holdout and attack time must be disjoint; attacks may touch."""

    ordered = sorted(runs, key=lambda run: run.start_ts)
    latest = ordered[0]
    for run in ordered[1:]:
        if run.start_ts < latest.end_ts and "benign" in (run.kind, latest.kind):
            raise ValueError(
                f"{latest.run_id} and {run.run_id} overlap around {run.start_ts}; "
                "leave 5 minutes around every attack"
            )
        latest = max(latest, run, key=lambda item: item.end_ts)


def collect_logs(root: Path, runs: Sequence[GroundTruthRun], out: Path) -> None:
    """Join the rotated logs, keeping only records inside a run."""

    spans = [(run.start_ts.timestamp(), run.end_ts.timestamp()) for run in runs]
    out.mkdir(parents=True)
    for log in LOGS:
        # "conn.*" and not "conn*": zeekctl also writes conn-summary text files.
        sources = sorted(path for path in root.rglob(f"{log}.*") if path.is_file())
        if not sources:
            print(f"warning: no {log} log under {root}", file=sys.stderr)
        with (out / f"{log}.log").open("w", encoding="utf-8") as target:
            for path in sources:
                opener = gzip.open if path.suffix == ".gz" else open
                with opener(path, "rt", encoding="utf-8") as handle:
                    for number, line in enumerate(handle, start=1):
                        if not line.strip():
                            continue
                        try:
                            ts = float(json.loads(line)["ts"])
                        except (KeyError, TypeError, ValueError) as exc:
                            raise ValueError(
                                f"{path}:{number}: not a Zeek JSON record: {exc}"
                            ) from exc
                        if any(start <= ts < end for start, end in spans):
                            target.write(line if line.endswith("\n") else line + "\n")


def evaluate(
    detector: str,
    model: Path,
    holdout: Sequence[GroundTruthRun],
    attacks: Sequence[GroundTruthRun],
    runs_dir: Path,
) -> dict:
    metadata = ModelMetadata.model_validate_json(
        (model / "metadata.json").read_text(encoding="utf-8")
    )

    def alerting(run: GroundTruthRun) -> list:
        snapshots = snapshots_for_run(detector, model, runs_dir / run.run_id, metadata)
        return [event for event in score_two_component(model, snapshots) if event.is_alert]

    false_alerts = [
        alert for run in holdout for alert in build_ml_alerts(alerting(run))
    ]
    for alert in false_alerts:
        print(f"  false alert: {detector} {alert.entities.get('src_ip')} {alert.timestamp}")
    mine = [run for run in attacks if detector in run.expected_detection]
    detected = 0
    for run in mine:
        found = any(
            event.entity.src_ip == run.attacker_ip
            and event.window.end > run.start_ts + MARGIN
            and event.window.start < run.end_ts - MARGIN
            for event in alerting(run)
        )
        detected += found
        if not found:
            print(f"  missed: {detector} {run.attacker_ip} {run.start_ts + MARGIN}")
    return {
        "bundle": str(model),
        "fp_count": len(false_alerts),
        "days": round(observed_days(holdout), 3),
        "recall": [detected, len(mine)],
    }


def verdict(entry: dict, budget: float) -> str | None:
    """Why a detector cannot be promoted, or ``None``."""

    detected, total = entry["recall"]
    if not total:
        return "no attack was listed for it"
    if detected != total:
        return f"detected {detected}/{total} attacks"
    if entry["fp_count"] / entry["days"] > budget:
        return f"{entry['fp_count']} false alerts in {entry['days']} days"
    return None


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--zeek", type=Path, required=True)
    parser.add_argument("--benign", type=parse_range, action="append", required=True)
    parser.add_argument("--holdout", type=parse_range, action="append", required=True)
    parser.add_argument("--attacks", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True, help="new directory")
    parser.add_argument("--out", type=Path, required=True, help="new model root")
    parser.add_argument("--bundle", type=Path, default=BUNDLE)
    parser.add_argument("--fp-budget", type=float, default=1.0, help="per day")
    parser.add_argument("--environment", default="target")
    args = parser.parse_args(argv)
    for path in (args.work, args.out):
        if path.exists():
            parser.error(f"{path} already exists")

    blocks = benign_blocks(args.benign)
    holdout = [
        benign_run(f"holdout-{index:03d}", *span)
        for index, span in enumerate(sorted(args.holdout))
    ]
    attacks = read_attacks(args.attacks)
    everything = [*blocks, *holdout, *attacks]
    reject_overlaps(everything)

    raw, runs_dir = args.work / "raw", args.work / "runs"
    collect_logs(args.zeek, everything, raw)
    prepare_lab_runs([raw], everything, runs_dir)
    shutil.rmtree(raw)

    evidence: dict = {"environment": args.environment, "detectors": {}}
    for detector, (key, _) in DETECTORS.items():
        model = args.work / "models" / key
        try:
            recalibrate_model(
                args.bundle / key,
                [runs_dir / run.run_id for run in blocks],
                model,
                fp_budget_per_day=args.fp_budget,
            )
        except InsufficientBenignWindows as exc:
            print(f"{detector}: HOLD, not enough benign traffic: {exc}")
            continue
        entry = evaluate(detector, model, holdout, attacks, runs_dir)
        reason = verdict(entry, args.fp_budget)
        detected, total = entry["recall"]
        print(
            f"{detector}: {'HOLD, ' + reason if reason else 'PASS'} | attacks "
            f"{detected}/{total} | false alerts {entry['fp_count']} in {entry['days']} days"
        )
        if reason is None:
            evidence["detectors"][detector] = entry

    (args.work / "evidence.json").write_text(
        json.dumps(evidence, indent=2) + "\n", encoding="utf-8"
    )
    if not evidence["detectors"]:
        print("nothing promoted")
        return 1
    print("promoted:", ", ".join(sorted(promote(evidence, args.out))), "->", args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
