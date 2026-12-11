"""Train the D6 lateral-movement rule scorer, calibrated on benign."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from ndr.contracts import ModelMetadata
from ndr.features.calibration import (
    InsufficientBenignWindows,
    calibrate_benign,
    score_rows,
    zero_window_floor,
)
from ndr.features.heuristics import (
    lateral_contributions,
    lateral_guard,
    raw_score,
)
from ndr.features.layer0 import Layer0Index
from ndr.features.lateral import (
    LATERAL_FEATURE_NAMES,
    LATERAL_FEATURE_SET_VERSION,
    LATERAL_MIN_EVENTS,
    LATERAL_WINDOW_SECONDS,
    build_lateral_snapshots,
    build_raw_lateral_profile,
    finalize_lateral_profile,
    load_lateral_events,
    save_lateral_profile,
)
from ndr.splits import RunSplit, benign_runs, load_runs

LATERAL_MODEL_VERSION = "0.2.0"
LATERAL_MODEL_NAME = "lateral_rule"
CALIBRATOR_NAME = "D6"
DEFAULT_FP_BUDGET_PER_DAY = 0.5


def raw_scores(snapshots: list) -> np.ndarray:
    return np.asarray(
        [
            raw_score(lateral_contributions(snapshot.features))
            for snapshot in snapshots
        ],
        dtype=float,
    )


def train_lateral(
    split: RunSplit,
    out_dir: Path,
    seed: int = 42,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
) -> ModelMetadata:
    """Build the benign SMB graph baseline and calibrate the rule chain.

    ``seed`` is kept for the shared trainer signature. ``split.calibration``
    must hold only benign runs; a quarter too short to resolve ``F`` raises
    :class:`~ndr.features.calibration.InsufficientBenignWindows`.
    """

    benign_train = benign_runs(
        load_runs(split.train, "smb_mapping.jsonl"), "train", attacks_allowed=True
    )

    benign_events = []
    for _, mapping_path in benign_train:
        benign_events.extend(load_lateral_events(mapping_path.parent))
    if not benign_events:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)

    baseline = build_raw_lateral_profile(benign_events)
    baseline.feature_set_version = LATERAL_FEATURE_SET_VERSION

    train_snapshots = []
    for _, mapping_path in benign_train:
        train_snapshots.extend(
            build_lateral_snapshots(
                load_lateral_events(mapping_path.parent),
                baseline,
                layer0=Layer0Index.from_run_dir(mapping_path.parent),
            )
        )
    if not train_snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)
    baseline = finalize_lateral_profile(baseline, train_snapshots)

    calibration_runs = benign_runs(
        load_runs(split.calibration, "smb_mapping.jsonl"), "calibration"
    )
    calibration_snapshots = []
    for _, mapping_path in calibration_runs:
        calibration_snapshots.extend(
            build_lateral_snapshots(
                load_lateral_events(mapping_path.parent),
                baseline,
                layer0=Layer0Index.from_run_dir(mapping_path.parent),
            )
        )
    if not calibration_snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, zero_window_floor(), 0)

    raw_calibration = raw_scores(calibration_snapshots)
    calibrator, threshold = calibrate_benign(
        raw_calibration,
        [run for run, _ in calibration_runs],
        CALIBRATOR_NAME,
        fp_budget_per_day,
    )

    train_rows = score_rows(
        calibrator,
        calibrator.p_values(
            raw_scores(train_snapshots),
            [snapshot.snapshot_id for snapshot in train_snapshots],
        ),
        threshold,
        [lateral_guard(snapshot.features) for snapshot in train_snapshots],
    )

    metadata = ModelMetadata(
        model_name=LATERAL_MODEL_NAME,
        version=LATERAL_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=LATERAL_FEATURE_SET_VERSION,
        features=list(LATERAL_FEATURE_NAMES),
        threshold=threshold,
        normalization={},
        scorer="heuristic",
        calibration=calibrator.summary(fp_budget_per_day),
        training={
            "runs": [run.run_id for run, _ in benign_train],
            "windows": len(train_snapshots),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": len(calibration_snapshots),
            "window_seconds": LATERAL_WINDOW_SECONDS,
            "min_events": LATERAL_MIN_EVENTS,
            "fp_budget_per_day": fp_budget_per_day,
            "run_filename": "smb_mapping.jsonl",
            "seed": seed,
        },
        metrics={
            "train_alert_rate": sum(1 for row in train_rows if row.is_alert)
            / len(train_rows)
        },
        owner="team-ndr",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    calibrator.save(out_dir / "calibration.npz")
    save_lateral_profile(baseline, out_dir / "lateral_baseline.json")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
