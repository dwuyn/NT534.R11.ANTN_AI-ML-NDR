"""Train the D2 port-scan heuristic scorer on benign, calibrated held-out."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from ndr.contracts import ModelMetadata
from ndr.features.baseline import (
    build_raw_profile,
    finalize_profile,
    save_profile,
)
from ndr.features.calibration import (
    InsufficientBenignWindows,
    calibrate_benign,
    score_rows,
    zero_window_floor,
)
from ndr.features.heuristics import raw_score, scan_contributions, scan_guard
from ndr.features.layer0 import Layer0Index
from ndr.features.scan import (
    SCAN_FEATURE_NAMES,
    SCAN_FEATURE_SET_VERSION,
    SCAN_MIN_EVENTS,
    SCAN_WINDOW_SECONDS,
    build_scan_snapshots,
)
from ndr.splits import RunSplit, benign_runs, load_runs
from ndr.zeek import iter_conn_jsonl

SCAN_MODEL_VERSION = "0.1.0"
SCAN_MODEL_NAME = "scan_heuristic"
CALIBRATOR_NAME = "D2"
DEFAULT_FP_BUDGET_PER_DAY = 1.0


def raw_scores(snapshots: list) -> np.ndarray:
    """Raw heuristic score (sum of the spec §5.2 terms) per snapshot."""

    return np.asarray(
        [raw_score(scan_contributions(snapshot.features)) for snapshot in snapshots],
        dtype=float,
    )


def _snapshots_for_run(
    conn_path: Path, baseline
) -> list:
    # build_scan_snapshots streams the records; materialising the list would
    # keep every ConnRecord alive on top of the window buckets.
    return build_scan_snapshots(
        iter_conn_jsonl(conn_path),
        baseline,
        layer0=Layer0Index.from_run_dir(conn_path.parent),
    )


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

    benign_train = benign_runs(
        load_runs(split.train), "train", attacks_allowed=True
    )

    records = []
    for _, conn_path in benign_train:
        records.extend(iter_conn_jsonl(conn_path))
    if not records:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)

    profile = build_raw_profile(records)
    # The per-run snapshot pass re-reads every capture; keeping the training
    # records alive doubles peak memory on multi-million-connection days.
    del records
    profile.feature_set_version = SCAN_FEATURE_SET_VERSION
    train_snapshots = []
    for _, conn_path in benign_train:
        train_snapshots.extend(_snapshots_for_run(conn_path, profile))
    if not train_snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)
    profile = finalize_profile(profile, train_snapshots)

    calibration_runs = benign_runs(load_runs(split.calibration), "calibration")
    calibration_snapshots = []
    for _, conn_path in calibration_runs:
        calibration_snapshots.extend(_snapshots_for_run(conn_path, profile))
    if not calibration_snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, zero_window_floor(), 0)

    raw_calibration = raw_scores(calibration_snapshots)
    calibrator, threshold = calibrate_benign(
        raw_calibration,
        [run for run, _ in calibration_runs],
        CALIBRATOR_NAME,
        fp_budget_per_day,
    )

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
