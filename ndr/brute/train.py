"""Train the D3 brute-force heuristic scorer on benign, calibrated held-out."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import numpy as np

from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.brute import (
    BRUTE_FEATURE_NAMES,
    BRUTE_FEATURE_SET_VERSION,
    BRUTE_MIN_EVENTS,
    BRUTE_WINDOW_SECONDS,
    BruteBaselineProfile,
    build_brute_snapshots,
    build_raw_brute_profile,
    finalize_brute_profile,
    load_auth_records,
    save_brute_profile,
)
from ndr.features.calibration import BenignCalibrator, score_rows
from ndr.features.heuristics import (
    brute_contributions,
    brute_guard,
    raw_score,
)
from ndr.splits import RunSplit, observed_days, load_runs

BRUTE_MODEL_VERSION = "0.1.0"
BRUTE_MODEL_NAME = "brute_heuristic"
CALIBRATOR_NAME = "D3"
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
        [
            raw_score(brute_contributions(snapshot.features))
            for snapshot in snapshots
        ],
        dtype=float,
    )


def _snapshots_for_run(
    run_dir: Path,
    baseline: BruteBaselineProfile,
    min_events: int,
) -> list:
    return build_brute_snapshots(
        load_auth_records(run_dir), baseline, min_events=min_events
    )


def train_brute(
    split: RunSplit,
    out_dir: Path,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
    min_events: int = BRUTE_MIN_EVENTS,
) -> ModelMetadata:
    """Build the auth baseline from ``split.train`` benign runs.

    The alert threshold comes from the conformal calibration on benign
    windows of ``split.calibration``: ``alpha = min(F / W_day, alpha_max)``
    (spec §4.2), so the calibration quarter must span at least ``2/F`` days
    and hold at least ``2 / alpha`` benign windows.
    """

    train_runs = load_runs(split.train, "ssh.jsonl")
    benign_train = [(run, path) for run, path in train_runs if run.kind == "benign"]
    if not benign_train:
        raise ValueError("no benign runs in split.train")

    records = []
    for _, ssh_path in benign_train:
        records.extend(load_auth_records(ssh_path.parent))
    if not records:
        raise ValueError("benign train runs contain no auth records")

    profile = build_raw_brute_profile(records)
    train_snapshots = []
    for _, ssh_path in benign_train:
        train_snapshots.extend(
            _snapshots_for_run(ssh_path.parent, profile, min_events)
        )
    if not train_snapshots:
        raise ValueError("benign train runs produced no auth windows")
    profile = finalize_brute_profile(profile, train_snapshots)

    calibration_runs = _benign(load_runs(split.calibration, "ssh.jsonl"), "calibration")
    calibration_snapshots = []
    for _, ssh_path in calibration_runs:
        calibration_snapshots.extend(
            _snapshots_for_run(ssh_path.parent, profile, min_events)
        )
    if not calibration_snapshots:
        raise ValueError("calibration runs produced no benign auth windows")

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
        [brute_guard(snapshot.features) for snapshot in train_snapshots],
    )

    metadata = ModelMetadata(
        model_name=BRUTE_MODEL_NAME,
        version=BRUTE_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=BRUTE_FEATURE_SET_VERSION,
        features=list(BRUTE_FEATURE_NAMES),
        threshold=threshold,
        normalization={},
        scorer="heuristic",
        calibration=calibrator.summary(fp_budget_per_day),
        training={
            "runs": [run.run_id for run, _ in benign_train],
            "windows": len(train_snapshots),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": len(calibration_snapshots),
            "window_seconds": BRUTE_WINDOW_SECONDS,
            "min_events": min_events,
            "fp_budget_per_day": fp_budget_per_day,
        },
        metrics={
            "train_alert_rate": sum(1 for row in train_rows if row.is_alert)
            / len(train_rows)
        },
        owner="team-ndr",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    save_brute_profile(profile, out_dir / "baseline.json")
    calibrator.save(out_dir / "calibration.npz")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
