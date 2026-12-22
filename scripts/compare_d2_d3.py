"""Run the fixed D2/D3 training-source comparison on archived Zeek telemetry."""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median

from ndr.eval_lab import _Run
from ndr.eval_ml_only import _detected_run_delays, _ml_signals, _score_detector
from ndr.evaluation import evaluate, wilson_interval
from ndr.lab import LAB_FP_BUDGET_PER_DAY, LAB_RUN_FILENAMES, train_lab_detector
from ndr.splits import RunSplit, load_runs, load_splits
from ndr.two_component import TWO_COMPONENT_SCORER, validate_ml_only

DETECTORS = ("D2", "D3")
IOT_SCAN_CAPTURES = (
    "iot-23/iot23-ctu-iot-malware-capture-1-1-partofahorizontalportscan-1525879800",
    "iot-23/iot23-ctu-iot-malware-capture-3-1-partofahorizontalportscan-1526755800",
)


def validate_partitions(partitions: dict[str, list[_Run]]) -> None:
    """Reject shared IDs/paths/captures and overlapping source time across roles."""
    run_ids, paths, captures = set(), set(), {}
    intervals = defaultdict(list)
    for role, runs in partitions.items():
        for run in runs:
            record = run.record
            path = run.path.resolve()
            if path in paths or record.run_id in run_ids:
                raise ValueError(f"duplicate run or path: {record.run_id}")
            paths.add(path)
            run_ids.add(record.run_id)
            if record.source != "lab-v3" and record.cv_group:
                key = (record.source, record.cv_group)
                if captures.setdefault(key, role) != role:
                    raise ValueError(f"public capture split between roles: {key}")
            intervals[record.source].append((record.start_ts, record.end_ts, role))
    for source, items in intervals.items():
        ends = {}
        for start, end, role in sorted(items):
            if any(
                previous > start for other, previous in ends.items() if other != role
            ):
                raise ValueError(
                    f"timestamp overlap between roles in {source} at {start}"
                )
            ends[role] = max(end, ends.get(role, end))


def _runs(paths: list[Path], detector: str) -> list[_Run]:
    return [
        _Run(record, log.parent)
        for record, log in load_runs(paths, LAB_RUN_FILENAMES[detector])
    ]


def _public_sets(detector: str, public: Path, config: Path) -> dict[str, list[_Run]]:
    existing = json.loads((config / f"{detector}.json").read_text())
    if detector == "D2":
        train = [
            name
            for name in existing["train"]
            if name.startswith(("d1/cic-benign-", "d2/cic-portscan-"))
        ]
        report = {
            "IoT-23": [
                *IOT_SCAN_CAPTURES,
                *(
                    name
                    for name in existing["report"]
                    if name.startswith("iot-23/") and "-benign-" in name
                ),
            ],
        }
    else:
        train = [
            *existing["train"],
            *(name for name in existing["report"] if name.endswith("-patator-1")),
        ]
        report = {
            "CIC-IDS-2017-benign": [
                name for name in existing["report"] if name.startswith("d3/cic-benign-")
            ],
            "CSE-CIC-IDS2018-attack": [
                name
                for name in existing["report"]
                if name.startswith("cse-cic-ids2018/")
            ],
        }
    return {
        key: _runs([public / name for name in names], detector)
        for key, names in {"train": train, **report}.items()
    }


def _check_public(runs: list[_Run], qc: dict, detector: str) -> None:
    for run in runs:
        record = run.record
        if qc[record.run_id]["flags"]:
            raise ValueError(f"public run did not pass QC: {record.run_id}")
        if record.kind == "attack" and (
            detector not in record.expected_detection or not record.attacker_ip
        ):
            raise ValueError(f"no usable {detector} label: {record.run_id}")


def _measure(detector, model_dir, metadata, runs):
    result = _score_detector(detector, model_dir, metadata, runs)
    records = [run.record for run in runs]
    attacks = [record for record in records if record.kind == "attack"]
    arms = {}
    for label, events in (
        ("combined", result.combined_events),
        ("iforest", result.iforest_events),
    ):
        signals = _ml_signals(events, result.kinds)
        matches = _detected_run_delays(signals, attacks)
        if any(record.kind == "benign" for record in records):
            metrics = evaluate(signals.alerts, events, records, signals.kinds)
            if not attacks:
                metrics["run_recall"] = None
        else:
            metrics = {
                "report_days": 0,
                "alert_fp_per_day": None,
                "mttd_seconds": median(matches.values()) if matches else None,
                "run_recall": {
                    "detected": len(matches),
                    "total": len(attacks),
                    "value": len(matches) / len(attacks),
                    "ci_low": wilson_interval(len(matches), len(attacks))[0],
                    "ci_high": wilson_interval(len(matches), len(attacks))[1],
                },
            }
        arms[label] = {**metrics, "detected_run_ids": sorted(matches)}
    return {"windows": result.levels, "arms": arms}


def _dump(path: Path, value) -> None:
    with path.open("x", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")


def compare(public: Path, pve: Path, out: Path, config: Path) -> dict:
    splits = load_splits(pve / "splits.json", pve)
    qc = json.loads((public / "qc.json").read_text())["runs"]
    experiments, manifest = {}, {}
    for detector in DETECTORS:
        public_sets = _public_sets(detector, public, config)
        _check_public(
            [run for runs in public_sets.values() for run in runs], qc, detector
        )
        public_train = public_sets.pop("train")
        pve_train, calibration, pve_report = (
            _runs(getattr(splits[detector], role), detector)
            for role in ("train", "calibration", "report")
        )
        train = {
            "public_only": public_train,
            "pve_only": pve_train,
            "public_plus_pve": public_train + pve_train,
        }
        report = {"PVE": pve_report, **public_sets}
        validate_partitions(
            {
                "train": train["public_plus_pve"],
                "calibration": calibration,
                "report": pve_report,
                **public_sets,
            }
        )
        for arm, runs in train.items():
            if {run.record.kind for run in runs} != {"attack", "benign"}:
                raise ValueError(f"{detector} {arm}: training needs both classes")
        experiments[detector] = (train, calibration, report)
        manifest[detector] = {
            "train": {
                key: [str(x.path) for x in values] for key, values in train.items()
            },
            "calibration": [str(x.path) for x in calibration],
            "report": {
                key: [str(x.path) for x in values] for key, values in report.items()
            },
        }

    out.mkdir(parents=True, exist_ok=False)
    _dump(out / "split.json", manifest)
    comparison = {
        "calibration": "shared held-out PVE benign",
        "nominal_budget_per_day": LAB_FP_BUDGET_PER_DAY,
        "diagnostic_only": True,
        "deploy": False,
        "detectors": {},
    }
    for detector, (training, calibration, report) in experiments.items():
        results = {}
        for arm, training_runs in training.items():
            model_dir = out / "models" / detector / arm
            split = RunSplit(
                train=[x.path for x in training_runs],
                calibration=[x.path for x in calibration],
                report=[x.path for cohort in report.values() for x in cohort],
            )
            print(
                f"TRAIN {detector} {arm}: {dict(Counter(x.record.kind for x in training_runs))}",
                flush=True,
            )
            metadata = train_lab_detector(detector, split, model_dir, ml_only=True)
            validate_ml_only(model_dir, metadata)
            if metadata.scorer != TWO_COMPONENT_SCORER:
                raise ValueError(
                    f"{detector} {arm}: no supervised component; not a three-way comparison"
                )
            print(f"REPLAY {detector} {arm}", flush=True)
            results[arm] = {
                "calibration": metadata.calibration,
                "feature_names": metadata.features,
                "report": {
                    name: _measure(detector, model_dir, metadata, runs)
                    for name, runs in report.items()
                },
            }
        comparison["detectors"][detector] = results
        _dump(out / f"{detector}.json", results)
    _dump(out / "comparison.json", comparison)
    return comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("public", "pve", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    compare(args.public.resolve(), args.pve.resolve(), args.out, Path("configs/public"))


if __name__ == "__main__":
    main()
