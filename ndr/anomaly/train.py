"""Train the D1 Isolation Forest on benign windows, calibrated on held-out runs."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from ndr.contracts import GroundTruthRun, ModelMetadata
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
from ndr.features.conn import FEATURE_NAMES, FEATURE_SET_VERSION, build_snapshots
from ndr.features.windows import WINDOW_SECONDS
from ndr.splits import RunSplit, benign_runs, load_runs
from ndr.zeek import iter_conn_jsonl

MODEL_VERSION = "0.1.0"
MODEL_NAME = "anomaly_iforest"
CALIBRATOR_NAME = "D1"
DEFAULT_FP_BUDGET_PER_DAY = 5.0


def discover_runs(
    input_dir: Path, filename: str = "conn.jsonl"
) -> list[tuple[GroundTruthRun, Path]]:
    paths = sorted(input_dir.glob("*/run.json"))
    if not paths:
        raise ValueError(f"no run.json under {input_dir}")
    discovered: list[tuple[GroundTruthRun, Path]] = []
    for path in paths:
        try:
            run = GroundTruthRun.model_validate_json(path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f"{path}: {exc}") from exc
        data_path = path.parent / filename
        if not data_path.is_file():
            raise FileNotFoundError(data_path)
        discovered.append((run, data_path))
    return discovered


def raw_scores(
    pipeline: Pipeline,
    snapshots: Sequence,
    features: Sequence[str] = FEATURE_NAMES,
) -> np.ndarray:
    """Raw detector score: ``-decision_function`` over named snapshot features."""

    matrix = np.asarray(
        [[snapshot.features[name] for name in features] for snapshot in snapshots],
        dtype=float,
    )
    return -pipeline.decision_function(matrix)


def train(
    split: RunSplit,
    out_dir: Path,
    seed: int = 42,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
    contamination: float = 0.01,
) -> ModelMetadata:
    """Fit D1 on ``split.train`` benign runs and calibrate it on ``split.calibration``.

    The alert threshold follows spec §4.2: ``alpha = min(F / W_day, alpha_max)``
    from the held-out benign p-values, so ``|B| >= 2 / alpha`` must hold or the
    calibrator raises and the corpus needs more calibration days.
    """

    train_runs = benign_runs(
        load_runs(split.train), "train", attacks_allowed=True
    )

    records = []
    for _, conn_path in train_runs:
        records.extend(iter_conn_jsonl(conn_path))
    if not records:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)

    profile = build_raw_profile(records)
    snapshots = build_snapshots(records, profile)
    if not snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)
    if len(snapshots) < 100:
        raise ValueError(f"need >= 100 benign windows, got {len(snapshots)}")
    profile = finalize_profile(profile, snapshots)

    pipeline = Pipeline(
        steps=[
            ("scaler", RobustScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=200,
                    max_samples="auto",
                    contamination=contamination,
                    random_state=seed,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    matrix = np.asarray(
        [[snapshot.features[name] for name in FEATURE_NAMES] for snapshot in snapshots],
        dtype=float,
    )
    pipeline.fit(matrix)

    calibration_runs = benign_runs(load_runs(split.calibration), "calibration")
    calibration_snapshots = []
    for _, conn_path in calibration_runs:
        calibration_snapshots.extend(
            build_snapshots(iter_conn_jsonl(conn_path), profile)
        )
    if not calibration_snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, zero_window_floor(), 0)
    raw_calibration = raw_scores(pipeline, calibration_snapshots)
    calibrator, threshold = calibrate_benign(
        raw_calibration,
        [run for run, _ in calibration_runs],
        CALIBRATOR_NAME,
        fp_budget_per_day,
    )

    raw_train = raw_scores(pipeline, snapshots)
    train_ids = [snapshot.snapshot_id for snapshot in snapshots]
    train_rows = score_rows(
        calibrator,
        calibrator.p_values(raw_train, train_ids),
        threshold,
        [True] * len(train_ids),
    )

    metadata = ModelMetadata(
        model_name=MODEL_NAME,
        version=MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=FEATURE_SET_VERSION,
        features=list(FEATURE_NAMES),
        threshold=threshold,
        normalization={},
        scorer="iforest",
        calibration=calibrator.summary(fp_budget_per_day),
        training={
            "runs": [run.run_id for run, _ in train_runs],
            "windows": len(snapshots),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": len(calibration_snapshots),
            "contamination": contamination,
            "seed": seed,
            "window_seconds": WINDOW_SECONDS,
            "fp_budget_per_day": fp_budget_per_day,
        },
        metrics={
            "train_alert_rate": sum(1 for row in train_rows if row.is_alert)
            / len(train_rows)
        },
        owner="team-ndr",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, out_dir / "model.joblib")
    save_profile(profile, out_dir / "baseline.json")
    calibrator.save(out_dir / "calibration.npz")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
