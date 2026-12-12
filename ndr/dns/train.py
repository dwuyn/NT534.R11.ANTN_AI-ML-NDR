"""Train D7 DNS tunnelling (LightGBM log-odds + heuristic), calibrated on benign."""

from __future__ import annotations

from collections.abc import Collection
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np

from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.features.calibration import (
    BenignCalibrator,
    InsufficientBenignWindows,
    calibrate_benign,
    combined_component_p_values,
    score_rows,
    zero_window_floor,
)
from ndr.features.dns import (
    DNS_FEATURE_SET_VERSION,
    DNS_LGBM_FEATURES,
    build_dns_snapshots,
)
from ndr.features.dns_baseline import (
    build_raw_dns_profile,
    finalize_dns_profile,
    save_dns_profile,
)
from ndr.features.heuristics import dns_contributions, dns_guard, raw_score
from ndr.features.layer0 import Layer0Index
from ndr.features.lgbm import fit_lgbm, raw_scores
from ndr.features.windows import DNS_MIN_EVENTS, DNS_WINDOW_SECONDS
from ndr.splits import RunSplit, benign_runs, load_runs
from ndr.zeek import iter_dns_jsonl

DNS_MODEL_VERSION = "0.1.0"
DNS_MODEL_NAME = "dns_tunnel_lgbm"
DNS_HEURISTIC_MODEL_NAME = "dns_tunnel_heuristic"
CALIBRATOR_NAME = "D7"
COMPONENTS = 2
DEFAULT_FP_BUDGET_PER_DAY = 1.0


def _matrix(snapshots: list) -> np.ndarray:
    return np.asarray(
        [
            [snapshot.features[name] for name in DNS_LGBM_FEATURES]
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
    resolvers: Collection[str] = (),
    layer0: Layer0Index | None = None,
) -> list:
    snapshots = build_dns_snapshots(
        list(iter_dns_jsonl(dns_path)),
        baseline,
        min_events=min_events,
        resolvers=resolvers,
        layer0=layer0,
    )
    for snapshot in snapshots:
        snapshot.label = (
            1
            if run.kind == "attack" and snapshot.entity.src_ip == run.attacker_ip
            else 0
        )
    return snapshots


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
    resolvers: Collection[str] = (),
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
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)

    baseline = build_raw_dns_profile(baseline_records)
    baseline.feature_set_version = DNS_FEATURE_SET_VERSION

    train_snapshots = []
    train_layer0 = {
        dns_path.parent: Layer0Index.from_run_dir(dns_path.parent)
        for _, dns_path in train_inputs
    }
    for run, dns_path in train_inputs:
        train_snapshots.extend(
            _snapshots_for_run(
                run,
                dns_path,
                baseline,
                min_events=min_events,
                resolvers=resolvers,
                layer0=train_layer0[dns_path.parent],
            )
        )
    if not train_snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)
    baseline = finalize_dns_profile(baseline, train_snapshots)

    x_train, y_train = _matrix(train_snapshots), _labels(train_snapshots)
    if set(y_train) != {0, 1}:
        raise ValueError("training data must contain both classes")

    lgbm, lgbm_params = fit_lgbm(x_train, y_train, seed)

    calibration_runs = benign_runs(
        load_runs(split.calibration, "dns.jsonl"), "calibration"
    )
    calibration_snapshots = []
    calibration_layer0 = {
        dns_path.parent: Layer0Index.from_run_dir(dns_path.parent)
        for _, dns_path in calibration_runs
    }
    for run, dns_path in calibration_runs:
        calibration_snapshots.extend(
            _snapshots_for_run(
                run,
                dns_path,
                baseline,
                min_events=min_events,
                resolvers=resolvers,
                layer0=calibration_layer0[dns_path.parent],
            )
        )
    if not calibration_snapshots:
        raise InsufficientBenignWindows(
            CALIBRATOR_NAME, zero_window_floor(components=COMPONENTS), 0
        )
    guard_snapshots = [
        snapshot
        for snapshot in calibration_snapshots
        if dns_guard(snapshot.features, min_unique=min_events)
    ]
    if not guard_snapshots:
        raise InsufficientBenignWindows(
            CALIBRATOR_NAME, zero_window_floor(components=COMPONENTS), 0
        )

    raw_calibration_lgbm = raw_scores(lgbm, _matrix(guard_snapshots))
    raw_calibration_heuristic = heuristic_raw_scores(guard_snapshots)
    run_records = [run for run, _ in calibration_runs]
    calibrator_lgbm, threshold = calibrate_benign(
        raw_calibration_lgbm,
        run_records,
        f"{CALIBRATOR_NAME}-lgbm",
        fp_budget_per_day,
        components=COMPONENTS,
    )
    calibrator_heuristic, _ = calibrate_benign(
        raw_calibration_heuristic,
        run_records,
        f"{CALIBRATOR_NAME}-heuristic",
        fp_budget_per_day,
        components=COMPONENTS,
    )

    train_ids = [snapshot.snapshot_id for snapshot in train_snapshots]
    train_p, train_beyond = combined_component_p_values(
        (calibrator_lgbm, calibrator_heuristic),
        (raw_scores(lgbm, x_train), heuristic_raw_scores(train_snapshots)),
        train_ids,
    )
    train_rows = score_rows(
        calibrator_lgbm,
        train_p,
        threshold,
        [dns_guard(snapshot.features, min_unique=min_events) for snapshot in train_snapshots],
        train_beyond,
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
    calibration["guard_windows"] = float(len(guard_snapshots))

    metadata = ModelMetadata(
        model_name=DNS_MODEL_NAME,
        version=DNS_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=DNS_FEATURE_SET_VERSION,
        features=list(DNS_LGBM_FEATURES),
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
            "calibration_guard_windows": len(guard_snapshots),
            "window_seconds": DNS_WINDOW_SECONDS,
            "min_events": min_events,
            "fp_budget_per_day": fp_budget_per_day,
            "run_filename": "dns.jsonl",
            "seed": seed,
            "lgbm_params": lgbm_params,
            "resolvers": sorted(resolvers),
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

def train_dns_heuristic(
    split: RunSplit,
    out_dir: Path,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
    min_events: int = DNS_MIN_EVENTS,
    resolvers: Collection[str] = (),
) -> ModelMetadata:
    """Fit only the D7 heuristic (public-data decision: no learned scorer).

    The heuristic is ``log1p(unique_subdomains) × entropy_mean`` with the
    ``unique_subdomains >= 10`` guard; it is calibrated on the benign windows
    of ``split.calibration`` with a single component (no Bonferroni factor).
    """

    train_runs = load_runs(split.train, "dns.jsonl")
    benign_train = benign_runs(train_runs, "train", attacks_allowed=True)
    baseline_records = []
    for _, dns_path in benign_train:
        baseline_records.extend(iter_dns_jsonl(dns_path))
    if not baseline_records:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)

    baseline = build_raw_dns_profile(baseline_records)
    baseline.feature_set_version = DNS_FEATURE_SET_VERSION

    train_snapshots = []
    train_layer0 = {
        dns_path.parent: Layer0Index.from_run_dir(dns_path.parent)
        for _, dns_path in benign_train
    }
    for run, dns_path in benign_train:
        train_snapshots.extend(
            _snapshots_for_run(
                run,
                dns_path,
                baseline,
                min_events=min_events,
                resolvers=resolvers,
                layer0=train_layer0[dns_path.parent],
            )
        )
    if not train_snapshots:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)
    baseline = finalize_dns_profile(baseline, train_snapshots)

    calibration_runs = benign_runs(
        load_runs(split.calibration, "dns.jsonl"), "calibration"
    )
    calibration_snapshots = []
    calibration_layer0 = {
        dns_path.parent: Layer0Index.from_run_dir(dns_path.parent)
        for _, dns_path in calibration_runs
    }
    for run, dns_path in calibration_runs:
        calibration_snapshots.extend(
            _snapshots_for_run(
                run,
                dns_path,
                baseline,
                min_events=min_events,
                resolvers=resolvers,
                layer0=calibration_layer0[dns_path.parent],
            )
        )
    if not calibration_snapshots:
        raise InsufficientBenignWindows(
            CALIBRATOR_NAME, zero_window_floor(), 0
        )
    guard_snapshots = [
        snapshot
        for snapshot in calibration_snapshots
        if dns_guard(snapshot.features, min_unique=min_events)
    ]
    if not guard_snapshots:
        raise InsufficientBenignWindows(
            CALIBRATOR_NAME, zero_window_floor(), 0
        )
    raw_calibration = heuristic_raw_scores(guard_snapshots)
    run_records = [run for run, _ in calibration_runs]
    calibrator, threshold = calibrate_benign(
        raw_calibration,
        run_records,
        CALIBRATOR_NAME,
        fp_budget_per_day,
    )

    train_ids = [snapshot.snapshot_id for snapshot in train_snapshots]
    train_raw = heuristic_raw_scores(train_snapshots)
    train_rows = score_rows(
        calibrator,
        calibrator.p_values(train_raw, train_ids),
        threshold,
        [dns_guard(snapshot.features, min_unique=min_events) for snapshot in train_snapshots],
    )

    metadata = ModelMetadata(
        model_name=DNS_HEURISTIC_MODEL_NAME,
        version=DNS_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=DNS_FEATURE_SET_VERSION,
        features=list(DNS_LGBM_FEATURES),
        threshold=threshold,
        normalization={},
        scorer="heuristic",
        calibration={
            **calibrator.summary(fp_budget_per_day),
            "guard_windows": float(len(guard_snapshots)),
        },
        training={
            "runs": [run.run_id for run, _ in benign_train],
            "windows": len(train_snapshots),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": len(calibration_snapshots),
            "calibration_guard_windows": len(guard_snapshots),
            "window_seconds": DNS_WINDOW_SECONDS,
            "min_events": min_events,
            "fp_budget_per_day": fp_budget_per_day,
            "run_filename": "dns.jsonl",
            "resolvers": sorted(resolvers),
        },
        metrics={
            "train_alert_rate": sum(1 for row in train_rows if row.is_alert)
            / len(train_rows)
        },
        owner="team-ndr",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    calibrator.save(out_dir / "calibration_heuristic.npz")
    save_dns_profile(baseline, out_dir / "dns_baseline.json")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
