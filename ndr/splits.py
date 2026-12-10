"""Explicit train/calibration/report run splits for ML training and calibration."""

from __future__ import annotations

import json
import math
from collections.abc import Sequence
from pathlib import Path

from ndr.contracts import GroundTruthRun, StrictModel

MANIFEST_NAME = "run.json"
SECTIONS = ("train", "calibration", "report")


class RunSplit(StrictModel):
    """Run directories (each holding a ``run.json``) per split section."""

    train: list[Path]
    calibration: list[Path]
    report: list[Path]


def _read_run(run_dir: Path) -> GroundTruthRun:
    manifest = run_dir / MANIFEST_NAME
    if not manifest.is_file():
        raise FileNotFoundError(manifest)
    try:
        return GroundTruthRun.model_validate_json(manifest.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"{manifest}: {exc}") from exc


def load_runs(
    run_dirs: Sequence[Path], filename: str = "conn.jsonl"
) -> list[tuple[GroundTruthRun, Path]]:
    """Load explicit run directories, sorted by ``run_id``.

    The explicit-directory equivalent of :func:`ndr.anomaly.train.discover_runs`.
    """
    loaded = [(_read_run(run_dir), run_dir) for run_dir in run_dirs]
    loaded.sort(key=lambda item: item[0].run_id)
    runs: list[tuple[GroundTruthRun, Path]] = []
    for record, run_dir in loaded:
        data_path = run_dir / filename
        if not data_path.is_file():
            raise FileNotFoundError(data_path)
        runs.append((record, data_path))
    return runs


def benign_runs(
    runs: Sequence[tuple[GroundTruthRun, Path]],
    section: str,
    attacks_allowed: bool = False,
) -> list[tuple[GroundTruthRun, Path]]:
    """Select benign runs from one split section.

    Calibration sections must hold only benign runs so no attack window can
    leak into the benign score distribution. Train sections may carry attack
    runs for supervised baselines; they are filtered out here.
    """

    benign = [(run, path) for run, path in runs if run.kind == "benign"]
    if not benign:
        raise ValueError(f"no benign runs in split.{section}")
    if not attacks_allowed and len(benign) != len(runs):
        ignored = [run.run_id for run, _ in runs if run.kind != "benign"]
        raise ValueError(
            f"split.{section} must hold only benign runs, got attack runs: "
            f"{', '.join(ignored)}"
        )
    return benign


def ordered_split(input_dir: Path) -> RunSplit:
    """Deterministic split stratified by benign ``variant``.

    Benign runs are grouped by variant (sorted by ``run_id`` within a group)
    and each group independently gets ``ceil(n/2)`` train, ``ceil(n/4)``
    calibration and the rest report. This keeps every benign family (CDN
    browsing, updates, ...) in both train and calibration, so a family seen
    only in calibration cannot sit at the top of the benign score range.
    Families with fewer than three runs allocate train first, then
    calibration. Attack runs keep the original half/rest split.
    """

    manifests = sorted(input_dir.glob(f"*/{MANIFEST_NAME}"))
    if not manifests:
        raise ValueError(f"no {MANIFEST_NAME} under {input_dir}")
    runs = sorted(
        ((_read_run(path.parent), path.parent) for path in manifests),
        key=lambda item: (item[0].run_id, item[1].name),
    )

    benign_by_variant: dict[str, list[Path]] = {}
    attack: list[Path] = []
    for record, run_dir in runs:
        if record.kind == "benign":
            benign_by_variant.setdefault(record.variant, []).append(run_dir)
        else:
            attack.append(run_dir)

    train_benign: list[Path] = []
    calibration_benign: list[Path] = []
    report_benign: list[Path] = []
    for group in benign_by_variant.values():
        count = len(group)
        if count >= 3:
            train_count = math.ceil(count / 2)
            calibration_count = math.ceil(count / 4)
        else:
            train_count = min(1, count)
            calibration_count = count - train_count
        train_benign.extend(group[:train_count])
        calibration_benign.extend(
            group[train_count : train_count + calibration_count]
        )
        report_benign.extend(group[train_count + calibration_count :])

    if min(len(train_benign), len(calibration_benign)) < 1:
        raise ValueError(
            "need at least 1 benign run in train and calibration "
            f"(got {len(train_benign)} train, {len(calibration_benign)} "
            f"calibration from {len(runs) - len(attack)} benign runs); "
            "add runs until every variant reaches train and calibration"
        )

    train_attack = math.ceil(len(attack) / 2)

    return RunSplit(
        train=attack[:train_attack] + train_benign,
        calibration=calibration_benign,
        report=attack[train_attack:] + report_benign,
    )


def load_splits(path: Path, runs_root: Path) -> dict[str, RunSplit]:
    """Load a ``{"D1": {...}}`` manifest; entries are relative to ``runs_root``."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: expected an object mapping dataset to split")

    splits: dict[str, RunSplit] = {}
    for dataset, raw in payload.items():
        if dataset.startswith("_"):
            continue
        split = RunSplit.model_validate(raw)
        if not split.calibration:
            raise ValueError(
                f"{path}: dataset {dataset} has an empty calibration section; "
                "thresholds must be calibrated on held-out benign runs"
            )
        seen: dict[str, str] = {}
        resolved: dict[str, list[Path]] = {}
        for section in SECTIONS:
            run_dirs: list[Path] = []
            for entry in getattr(split, section):
                run_dir = entry if entry.is_absolute() else runs_root / entry
                if not (run_dir / MANIFEST_NAME).is_file():
                    raise FileNotFoundError(run_dir / MANIFEST_NAME)
                if run_dir.name in seen:
                    raise ValueError(
                        f"run {run_dir.name} appears in both "
                        f"{seen[run_dir.name]} and {section} (dataset {dataset})"
                    )
                seen[run_dir.name] = section
                run_dirs.append(run_dir)
            resolved[section] = run_dirs
        splits[dataset] = RunSplit(**resolved)
    return splits


def observed_days(runs: Sequence[GroundTruthRun]) -> float:
    """Total observed run duration in days; rates are expressed per observed day."""
    total_seconds = 0.0
    for record in runs:
        seconds = (record.end_ts - record.start_ts).total_seconds()
        if seconds <= 0:
            raise ValueError(
                f"run {record.run_id} has non-positive duration ({seconds}s)"
            )
        total_seconds += seconds
    return total_seconds / 86400.0
