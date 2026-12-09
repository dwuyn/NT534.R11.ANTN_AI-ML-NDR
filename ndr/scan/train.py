"""Train the D2 port-scan heuristic scorer on benign, calibrated held-out."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.baseline import (
    build_raw_profile,
    finalize_profile,
    save_profile,
)
from ndr.features.calibration import BenignCalibrator, score_rows
from ndr.features.heuristics import raw_score, scan_contributions, scan_guard
from ndr.features.scan import (
    SCAN_FEATURE_NAMES,
    SCAN_FEATURE_SET_VERSION,
    SCAN_MIN_EVENTS,
    SCAN_WINDOW_SECONDS,
    build_scan_snapshots,
)
from ndr.splits import RunSplit, load_runs, observed_days
from ndr.zeek import iter_conn_jsonl

SCAN_MODEL_VERSION = "0.1.0"
SCAN_MODEL_NAME = "scan_heuristic"
CALIBRATOR_NAME = "D2"
DEFAULT_FP_BUDGET_PER_DAY = 1.0


def _benign(
    runs: list[tuple[GroundTruthRun, Path]], section: str
) -> list[tuple[GroundTruthRun, Path]]:
    benign = [(run, path) for run, path in runs if run.kind == "benign"]
    if not benign:
        raise ValueError(f"no benign runs in split.{section}")
    if len(benign) != len(runs):
        ignored = [run.run_id for run, _ in runs if run.kind != "benign"]
        raise ValueError(
            f"split.{section} must hold only benign runs, got attack runs: "
            f"{', '.join(ignored)}"
        )
    return benign


def raw_scores(snapshots: list) -> np.ndarray:
    """Raw heuristic score (sum of the spec §5.2 terms) per snapshot."""

    return np.asarray(
        [raw_score(scan_contributions(snapshot.features)) for snapshot in snapshots],
        dtype=float,
    )


def _snapshots_for_run(
    conn_path: Path, baseline
) -> list:
    return build_scan_snapshots(list(iter_conn_jsonl(conn_path)), baseline)


def train_scan(
    split: RunSplit,
    out_dir: Path,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
) -> ModelMetadata:
    """Build the scan baseline from ``split.train`` benign runs.

    The alert threshold comes from the conformal calibration on benign
    windows of ``split.calibration``: ``alpha = min(F / W_day, alpha_max)``
    (spec §4.2), so the calibration quarter must span at least ``2/F`` days
    and hold at least ``2 / alpha`` benign windows.
    """

    train_runs = load_runs(split.train)
    benign_train = [(run, path) for run, path in train_runs if run.kind == "benign"]
    if not benign_train:
        raise ValueError("no benign runs in split.train")

    records = []
    for _, conn_path in benign_train:
        records.extend(iter_conn_jsonl(conn_path))
    if not records:
        raise ValueError("benign train runs contain no connection records")

    profile = build_raw_profile(records)
    profile.feature_set_version = SCAN_FEATURE_SET_VERSION
    train_snapshots = []
    for _, conn_path in benign_train:
        train_snapshots.extend(_snapshots_for_run(conn_path, profile))
    if not train_snapshots:
        raise ValueError("benign train runs produced no scan windows")
    profile = finalize_profile(profile, train_snapshots)

    calibration_runs = _benign(load_runs(split.calibration), "calibration")
    calibration_snapshots = []
    for _, conn_path in calibration_runs:
        calibration_snapshots.extend(_snapshots_for_run(conn_path, profile))
    if not calibration_snapshots:
        raise ValueError("calibration runs produced no benign scan windows")

    raw_calibration = raw_scores(calibration_snapshots)
    days = observed_days([run for run, _ in calibration_runs])
    calibrator = BenignCalibrator.fit(raw_calibration, days, CALIBRATOR_NAME)
    threshold = calibrator.threshold(fp_budget_per_day)

    raw_train = raw_scores(train_snapshots)
    train_ids = [snapshot.snapshot_id for snapshot in train_snapshots]
    train_rows = score_rows(
        calibrator,
        calibrator.p_values(raw_train, train_ids),
        threshold,
        [scan_guard(snapshot.features) for snapshot in train_snapshots],
    )

    metadata = ModelMetadata(
        model_name=SCAN_MODEL_NAME,
        version=SCAN_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=SCAN_FEATURE_SET_VERSION,
        features=list(SCAN_FEATURE_NAMES),
        threshold=threshold,
        normalization={},
        scorer="heuristic",
        calibration=calibrator.summary(fp_budget_per_day),
        training={
            "runs": [run.run_id for run, _ in benign_train],
            "windows": len(train_snapshots),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": len(calibration_snapshots),
            "window_seconds": SCAN_WINDOW_SECONDS,
            "min_events": SCAN_MIN_EVENTS,
            "fp_budget_per_day": fp_budget_per_day,
        },
        metrics={
            "train_alert_rate": sum(1 for row in train_rows if row.is_alert)
            / len(train_rows)
        },
        owner="team-ndr",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    save_profile(profile, out_dir / "baseline.json")
    calibrator.save(out_dir / "calibration.npz")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
