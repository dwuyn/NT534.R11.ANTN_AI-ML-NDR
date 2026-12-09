"""Train D7 DNS tunnelling (LightGBM log-odds + heuristic), calibrated on benign."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from lightgbm import LGBMClassifier

from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.calibration import (
    calibrate_benign,
    combine_p_values,
    score_rows,
)
from ndr.features.dns import (
    DNS_FEATURE_NAMES,
    DNS_FEATURE_SET_VERSION,
    build_dns_snapshots,
)
from ndr.features.dns_baseline import (
    build_raw_dns_profile,
    finalize_dns_profile,
    save_dns_profile,
)
from ndr.features.heuristics import dns_contributions, dns_guard, raw_score
from ndr.features.windows import DNS_MIN_EVENTS, DNS_WINDOW_SECONDS
from ndr.splits import RunSplit, benign_runs, load_runs, observed_days
from ndr.zeek import iter_dns_jsonl

DNS_MODEL_VERSION = "0.1.0"
DNS_MODEL_NAME = "dns_tunnel_lgbm"
CALIBRATOR_NAME = "D7"
DEFAULT_FP_BUDGET_PER_DAY = 1.0
ALPHA_MAX = 0.01


def _matrix(snapshots: list) -> np.ndarray:
    return np.asarray(
        [
            [snapshot.features[name] for name in DNS_FEATURE_NAMES]
            for snapshot in snapshots
        ],
        dtype=float,
    )


def _labels(snapshots: list) -> np.ndarray:
    return np.asarray([snapshot.label for snapshot in snapshots], dtype=int)


def _snapshots_for_run(
    run: GroundTruthRun,
    dns_path: Path,
    baseline,
    min_events: int = DNS_MIN_EVENTS,
) -> list:
    snapshots = build_dns_snapshots(
        list(iter_dns_jsonl(dns_path)), baseline, min_events=min_events
    )
    for snapshot in snapshots:
        snapshot.label = (
            1
            if run.kind == "attack" and snapshot.entity.src_ip == run.attacker_ip
            else 0
        )
    return snapshots


def lgbm_raw_scores(lgbm: LGBMClassifier, matrix: np.ndarray) -> np.ndarray:
    """LightGBM log-odds raw score per window (``predict(raw_score=True)``)."""

    return np.asarray(lgbm.predict(matrix, raw_score=True), dtype=float)


def heuristic_raw_scores(snapshots: list) -> np.ndarray:
    """D7 heuristic ``log1p(unique_subdomains) × entropy_mean`` per window."""

    return np.asarray(
        [
            raw_score(dns_contributions(snapshot.features))
            for snapshot in snapshots
        ],
        dtype=float,
    )


def train_dns(
    split: RunSplit,
    out_dir: Path,
    seed: int = 42,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
    min_events: int = DNS_MIN_EVENTS,
) -> ModelMetadata:
    """Fit the D7 LGBM + heuristic components and calibrate their p-values.

    Both components are calibrated on the benign windows of
    ``split.calibration`` only; their p-values combine per spec §4.3 and the
    alert threshold follows ``alpha = min(F / W_day, alpha_max)`` (§4.2).
    A calibration slice too short to resolve ``F`` raises
    :class:`~ndr.features.calibration.InsufficientBenignWindows`.
    """

    train_runs = load_runs(split.train, "dns.jsonl")
    benign_train = benign_runs(
        train_runs, "train", attacks_allowed=True
    )
    train_inputs = benign_train + [
        item for item in train_runs if item[0].kind == "attack"
    ]

    baseline_records = []
    for _, dns_path in benign_train:
        baseline_records.extend(iter_dns_jsonl(dns_path))
    if not baseline_records:
        raise ValueError("benign train runs contain no DNS records")

    baseline = build_raw_dns_profile(baseline_records)
    baseline.feature_set_version = DNS_FEATURE_SET_VERSION

    train_snapshots = []
    for run, dns_path in train_inputs:
        train_snapshots.extend(
            _snapshots_for_run(run, dns_path, baseline, min_events=min_events)
        )
    if not train_snapshots:
        raise ValueError("train runs produced no DNS windows")
    baseline = finalize_dns_profile(baseline, train_snapshots)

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
        load_runs(split.calibration, "dns.jsonl"), "calibration"
    )
    calibration_snapshots = []
    for run, dns_path in calibration_runs:
        calibration_snapshots.extend(
            _snapshots_for_run(run, dns_path, baseline, min_events=min_events)
        )
    if not calibration_snapshots:
        raise ValueError("calibration runs produced no benign DNS windows")

    raw_calibration_lgbm = lgbm_raw_scores(lgbm, _matrix(calibration_snapshots))
    raw_calibration_heuristic = heuristic_raw_scores(calibration_snapshots)
    run_records = [run for run, _ in calibration_runs]
    calibrator_lgbm, _ = calibrate_benign(
        raw_calibration_lgbm,
        run_records,
        f"{CALIBRATOR_NAME}-lgbm",
        fp_budget_per_day,
    )
    calibrator_heuristic, _ = calibrate_benign(
        raw_calibration_heuristic,
        run_records,
        f"{CALIBRATOR_NAME}-heuristic",
        fp_budget_per_day,
    )

    # Both components score the same calibration windows, so the combined
    # threshold follows directly from W_day (§4.2), independent of either
    # calibrator's score scale.
    windows_per_day = len(calibration_snapshots) / observed_days(run_records)
    alpha = min(fp_budget_per_day / windows_per_day, ALPHA_MAX)
    threshold = 1.0 - alpha

    train_ids = [snapshot.snapshot_id for snapshot in train_snapshots]
    train_p = combine_p_values(
        calibrator_lgbm.p_values(
            lgbm_raw_scores(lgbm, x_train), train_ids
        ),
        calibrator_heuristic.p_values(
            heuristic_raw_scores(train_snapshots), train_ids
        ),
    )
    train_rows = score_rows(
        calibrator_lgbm,
        train_p,
        threshold,
        [dns_guard(snapshot.features) for snapshot in train_snapshots],
    )

    calibration = {
        f"lgbm_{key}": value
        for key, value in calibrator_lgbm.summary(fp_budget_per_day).items()
    }
    calibration.update(
        {
            f"heuristic_{key}": value
            for key, value in calibrator_heuristic.summary(
                fp_budget_per_day
            ).items()
        }
    )

    metadata = ModelMetadata(
        model_name=DNS_MODEL_NAME,
        version=DNS_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=DNS_FEATURE_SET_VERSION,
        features=list(DNS_FEATURE_NAMES),
        threshold=threshold,
        normalization={},
        scorer="lgbm+heuristic",
        calibration=calibration,
        training={
            "runs": [run.run_id for run, _ in train_inputs],
            "windows": len(train_snapshots),
            "positive_windows": int(np.sum(y_train)),
            "negative_windows": int(np.sum(y_train == 0)),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": len(calibration_snapshots),
            "window_seconds": DNS_WINDOW_SECONDS,
            "min_events": min_events,
            "fp_budget_per_day": fp_budget_per_day,
            "run_filename": "dns.jsonl",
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
    calibrator_lgbm.save(out_dir / "calibration_lgbm.npz")
    calibrator_heuristic.save(out_dir / "calibration_heuristic.npz")
    save_dns_profile(baseline, out_dir / "dns_baseline.json")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
