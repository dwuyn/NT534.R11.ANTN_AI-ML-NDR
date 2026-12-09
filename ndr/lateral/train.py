"""Train D6 lateral-movement LightGBM, calibrated on held-out benign traffic."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from lightgbm import LGBMClassifier

from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.calibration import calibrate_benign, score_rows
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

LATERAL_MODEL_VERSION = "0.1.0"
CALIBRATOR_NAME = "D6"
DEFAULT_FP_BUDGET_PER_DAY = 0.5


def _matrix(snapshots: list) -> np.ndarray:
    return np.asarray(
        [
            [snapshot.features[name] for name in LATERAL_FEATURE_NAMES]
            for snapshot in snapshots
        ],
        dtype=float,
    )


def _labels(snapshots: list) -> np.ndarray:
    return np.asarray([snapshot.label for snapshot in snapshots], dtype=int)


def _snapshots_for_run(
    run: GroundTruthRun, run_dir: Path, baseline
) -> list:
    snapshots = build_lateral_snapshots(
        load_lateral_events(run_dir), baseline
    )
    for snapshot in snapshots:
        snapshot.label = (
            1
            if run.kind == "attack"
            and snapshot.entity.src_ip == run.attacker_ip
            else 0
        )
    return snapshots


def train_lateral(
    split: RunSplit,
    out_dir: Path,
    seed: int = 42,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
) -> ModelMetadata:
    """Fit D6 on ``split.train`` and calibrate its log-odds on benign windows.

    ``split.calibration`` must hold only benign runs; a quarter too short to
    resolve ``F`` raises
    :class:`~ndr.features.calibration.InsufficientBenignWindows`.
    """

    train_runs = load_runs(split.train, "smb_mapping.jsonl")
    benign_train = benign_runs(train_runs, "train", attacks_allowed=True)
    train_inputs = benign_train + [
        item for item in train_runs if item[0].kind == "attack"
    ]

    benign_events = []
    for _, mapping_path in benign_train:
        benign_events.extend(load_lateral_events(mapping_path.parent))
    if not benign_events:
        raise ValueError("benign train runs contain no lateral events")

    baseline = build_raw_lateral_profile(benign_events)
    baseline.feature_set_version = LATERAL_FEATURE_SET_VERSION

    train_snapshots = []
    for run, mapping_path in train_inputs:
        train_snapshots.extend(
            _snapshots_for_run(run, mapping_path.parent, baseline)
        )
    if not train_snapshots:
        raise ValueError("train runs produced no lateral windows")
    baseline = finalize_lateral_profile(baseline, train_snapshots)

    x_train, y_train = _matrix(train_snapshots), _labels(train_snapshots)
    if set(y_train) != {0, 1}:
        raise ValueError("training data must contain both classes")

    lgbm_params = {
        "n_estimators": 100,
        "learning_rate": 0.05,
        "num_leaves": 8,
        "min_child_samples": 5,
        "subsample": 0.9,
        "colsample_bytree": 0.9,
        "class_weight": "balanced",
        "random_state": seed,
        "n_jobs": -1,
        "verbose": -1,
    }
    lgbm = LGBMClassifier(**lgbm_params)
    lgbm.fit(x_train, y_train)

    calibration_runs = benign_runs(
        load_runs(split.calibration, "smb_mapping.jsonl"), "calibration"
    )
    calibration_snapshots = []
    for run, mapping_path in calibration_runs:
        calibration_snapshots.extend(
            _snapshots_for_run(run, mapping_path.parent, baseline)
        )
    if not calibration_snapshots:
        raise ValueError("calibration runs produced no benign lateral windows")

    raw_calibration = np.asarray(
        lgbm.predict(_matrix(calibration_snapshots), raw_score=True),
        dtype=float,
    )
    calibrator, threshold = calibrate_benign(
        raw_calibration,
        [run for run, _ in calibration_runs],
        CALIBRATOR_NAME,
        fp_budget_per_day,
    )

    train_rows = score_rows(
        calibrator,
        calibrator.p_values(
            np.asarray(lgbm.predict(x_train, raw_score=True), dtype=float),
            [snapshot.snapshot_id for snapshot in train_snapshots],
        ),
        threshold,
        [True] * len(train_snapshots),
    )

    metadata = ModelMetadata(
        model_name="lateral_lgbm",
        version=LATERAL_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=LATERAL_FEATURE_SET_VERSION,
        features=list(LATERAL_FEATURE_NAMES),
        threshold=threshold,
        normalization={},
        scorer="lgbm",
        calibration=calibrator.summary(fp_budget_per_day),
        training={
            "runs": [run.run_id for run, _ in train_inputs],
            "windows": len(train_snapshots),
            "positive_windows": int(np.sum(y_train)),
            "negative_windows": int(np.sum(y_train == 0)),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": len(calibration_snapshots),
            "window_seconds": LATERAL_WINDOW_SECONDS,
            "min_events": LATERAL_MIN_EVENTS,
            "fp_budget_per_day": fp_budget_per_day,
            "run_filename": "smb_mapping.jsonl",
            "seed": seed,
            "lgbm_params": lgbm_params,
        },
        metrics={
            "train_alert_rate": sum(1 for row in train_rows if row.is_alert)
            / len(train_rows)
        },
        owner="team-ndr",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(lgbm, out_dir / "lgbm.joblib")
    calibrator.save(out_dir / "calibration.npz")
    save_lateral_profile(baseline, out_dir / "lateral_baseline.json")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
