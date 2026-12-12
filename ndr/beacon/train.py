"""Train D5 beaconing: RITA heuristic + Isolation Forest + novelty, two levels.

The three components are calibrated per window level against the held-out
benign windows of ``split.calibration`` (spec §4.2/§4.3); the Isolation Forest
is fit once on the benign windows of ``split.train`` and its raw
``-decision_function`` is conformally scored at either level. R17 adds a
monotone destination-novelty component because jittered C2 is *less* regular
than benign services and an Isolation Forest cannot rank destinations rarer
than every benign rehearsal at the top.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from ndr.beacon.model import anomaly_raw
from ndr.contracts import ModelMetadata
from ndr.features.baseline import (
    build_raw_profile,
    finalize_profile,
    save_profile,
)
from ndr.features.beacon import (
    BEACON_FEATURE_NAMES,
    BEACON_FEATURE_SET_VERSION,
    BEACON_IFOREST_FEATURES,
    BEACON_LEVELS,
    BEACON_LEVEL_HOP_SECONDS,
    BEACON_PERIODIC_SERVICES,
    build_beacon_snapshots,
)
from ndr.features.calibration import (
    BenignCalibrator,
    InsufficientBenignWindows,
    calibrate_benign,
    combined_component_p_values,
    score_rows,
    zero_window_floor,
)
from ndr.features.heuristics import (
    BEACON_ALLOWLIST_FANOUT,
    BEACON_ALLOWLIST_MULTIPLIER,
    beacon_guard,
    beacon_heuristic_score,
    beacon_novelty,
)
from ndr.features.layer0 import Layer0Index
from ndr.features.windows import BEACON_MIN_EVENTS
from ndr.splits import RunSplit, benign_runs, load_runs
from ndr.zeek import iter_conn_jsonl

BEACON_MODEL_VERSION = "0.4.0"
BEACON_MODEL_NAME = "beaconing_heuristic_iforest"
BEACON_MODEL_NAME_HEURISTIC = "beaconing_heuristic"
BEACON_SCORER_SCORECARD = "heuristic+iforest+novelty"
BEACON_SCORER_HEURISTIC = "heuristic"
BEACON_SCORERS = (BEACON_SCORER_SCORECARD, BEACON_SCORER_HEURISTIC)
CALIBRATOR_NAME = "D5"
COMPONENTS = 3
DEFAULT_FP_BUDGET_PER_DAY = 1.0
LEVEL_ORDER = tuple(BEACON_LEVELS)
# The Isolation Forest is fit on the primary (shortest, most data-rich)
# level and reused at both levels; p-values are always conformal per level.
IFOREST_LEVEL = "suspicion"
IFOREST_TREES = 500


def iforest_matrix(snapshots: list) -> np.ndarray:
    return np.asarray(
        [
            [snapshot.features[name] for name in BEACON_IFOREST_FEATURES]
            for snapshot in snapshots
        ],
        dtype=float,
    )


def _snapshots_for_run(
    conn_path: Path,
    baseline,
    window_sec: int,
    hop_sec: int,
    level: str,
    min_events: int = BEACON_MIN_EVENTS,
    layer0: Layer0Index | None = None,
) -> list:
    return build_beacon_snapshots(
        list(iter_conn_jsonl(conn_path)),
        baseline,
        min_events=min_events,
        window_sec=window_sec,
        hop_sec=hop_sec,
        level=level,
        layer0=layer0,
    )


def heuristic_raw_scores(snapshots: list) -> np.ndarray:
    """D5 heuristic raw score after the periodic-service allowlist."""

    return np.asarray(
        [beacon_heuristic_score(snapshot.features) for snapshot in snapshots],
        dtype=float,
    )


def novelty_raw_scores(snapshots: list) -> np.ndarray:
    """D5 destination-novelty raw score per window (R17)."""

    return np.asarray(
        [beacon_novelty(snapshot.features) for snapshot in snapshots],
        dtype=float,
    )


def _level_windows() -> dict[str, tuple[int, int]]:
    return {
        level: (window_sec, BEACON_LEVEL_HOP_SECONDS)
        for level, window_sec in BEACON_LEVELS.items()
    }


def train_beacon(
    split: RunSplit,
    out_dir: Path,
    seed: int = 42,
    fp_budget_per_day: float = DEFAULT_FP_BUDGET_PER_DAY,
    min_events: int = BEACON_MIN_EVENTS,
    scorer: str = BEACON_SCORER_SCORECARD,
) -> ModelMetadata:
    """Fit D5 on ``split.train`` benign runs and calibrate it per level.

    The Isolation Forest learns benign host-pair windows from ``split.train``;
    the heuristic, the forest and the destination-novelty score are then
    calibrated separately at the ``suspicion`` (900 s) and ``confirmed``
    (3600 s) window levels on the held-out benign windows of
    ``split.calibration``. Their p-values combine with a Bonferroni correction
    and each level alerts at ``alpha = min(F / W_day, alpha_max)`` (spec §4.2).
    A calibration slice too short to resolve ``F`` raises
    :class:`~ndr.features.calibration.InsufficientBenignWindows`.

    ``scorer="heuristic"`` trains the RITA-style heuristic alone (one
    component). The public-data audit chose it when the learned components
    failed the §6.4 environment probe; the scorecard remains the default for
    lab data where the target environment is known.
    """

    if scorer not in BEACON_SCORERS:
        raise ValueError(
            f"unknown D5 scorer {scorer!r}; choose from {', '.join(BEACON_SCORERS)}"
        )
    scorecard = scorer == BEACON_SCORER_SCORECARD
    components = COMPONENTS if scorecard else 1
    train_runs = load_runs(split.train)
    benign_train = benign_runs(train_runs, "train", attacks_allowed=True)

    records = []
    for _, conn_path in benign_train:
        records.extend(iter_conn_jsonl(conn_path))
    if not records:
        raise InsufficientBenignWindows(CALIBRATOR_NAME, 1, 0)

    profile = build_raw_profile(records)
    profile.feature_set_version = BEACON_FEATURE_SET_VERSION

    train_snapshots: dict[str, list] = {}
    train_layer0 = {
        conn_path.parent: Layer0Index.from_run_dir(conn_path.parent)
        for _, conn_path in benign_train
    }
    for level, (window_sec, hop_sec) in _level_windows().items():
        snapshots: list = []
        for _, conn_path in benign_train:
            snapshots.extend(
                _snapshots_for_run(
                    conn_path,
                    profile,
                    window_sec,
                    hop_sec,
                    level,
                    min_events=min_events,
                    layer0=train_layer0[conn_path.parent],
                )
            )
        if not snapshots:
            raise InsufficientBenignWindows(
                f"{CALIBRATOR_NAME}-{level}", 1, 0
            )
        train_snapshots[level] = snapshots
    profile = finalize_profile(profile, train_snapshots[IFOREST_LEVEL])

    iforest = None
    if scorecard:
        iforest = Pipeline(
            steps=[
                ("scaler", RobustScaler()),
                (
                    "iforest",
                    IsolationForest(
                        n_estimators=IFOREST_TREES,
                        max_samples="auto",
                        contamination=0.01,
                        random_state=seed,
                        n_jobs=-1,
                    ),
                ),
            ]
        )
        iforest.fit(iforest_matrix(train_snapshots[IFOREST_LEVEL]))

    calibration_runs = benign_runs(load_runs(split.calibration), "calibration")
    calibration_layer0 = {
        conn_path.parent: Layer0Index.from_run_dir(conn_path.parent)
        for _, conn_path in calibration_runs
    }
    run_records = [run for run, _ in calibration_runs]
    levels: dict[str, dict] = {}
    calibrators: dict[str, tuple[BenignCalibrator, ...]] = {}
    calibration: dict[str, float] = {}
    train_alert_rate: dict[str, float] = {}
    for level, (window_sec, hop_sec) in _level_windows().items():
        snapshots: list = []
        for _, conn_path in calibration_runs:
            snapshots.extend(
                _snapshots_for_run(
                    conn_path,
                    profile,
                    window_sec,
                    hop_sec,
                    level,
                    min_events=min_events,
                    layer0=calibration_layer0[conn_path.parent],
                )
            )
        if not snapshots:
            raise InsufficientBenignWindows(
                f"{CALIBRATOR_NAME}-{level}",
                zero_window_floor(components=components),
                0,
            )
        eligible = [
            snapshot
            for snapshot in snapshots
            if beacon_guard(snapshot.features)
        ]
        if not eligible:
            raise InsufficientBenignWindows(
                f"{CALIBRATOR_NAME}-{level}",
                zero_window_floor(components=components),
                0,
            )
        matrix = iforest_matrix(eligible) if iforest is not None else None
        calibrator_heuristic, threshold = calibrate_benign(
            heuristic_raw_scores(eligible),
            run_records,
            f"{CALIBRATOR_NAME}-{level}-heuristic",
            fp_budget_per_day,
            components=components,
        )
        calibrator_iforest = None
        calibrator_novelty = None
        if iforest is not None and matrix is not None:
            calibrator_iforest, _ = calibrate_benign(
                anomaly_raw(iforest, matrix),
                run_records,
                f"{CALIBRATOR_NAME}-{level}-iforest",
                fp_budget_per_day,
                components=components,
            )
            calibrator_novelty, _ = calibrate_benign(
                novelty_raw_scores(eligible),
                run_records,
                f"{CALIBRATOR_NAME}-{level}-novelty",
                fp_budget_per_day,
                components=components,
            )

        train_ids = [
            snapshot.snapshot_id for snapshot in train_snapshots[level]
        ]
        train_heuristic = heuristic_raw_scores(train_snapshots[level])
        if (
            iforest is not None
            and calibrator_iforest is not None
            and calibrator_novelty is not None
        ):
            train_p, train_beyond = combined_component_p_values(
                (
                    calibrator_heuristic,
                    calibrator_iforest,
                    calibrator_novelty,
                ),
                (
                    train_heuristic,
                    anomaly_raw(
                        iforest, iforest_matrix(train_snapshots[level])
                    ),
                    novelty_raw_scores(train_snapshots[level]),
                ),
                train_ids,
            )
        else:
            train_p = calibrator_heuristic.p_values(train_heuristic, train_ids)
            train_beyond = None
        rows = score_rows(
            calibrator_heuristic,
            train_p,
            threshold,
            [
                beacon_guard(snapshot.features)
                for snapshot in train_snapshots[level]
            ],
            train_beyond,
        )
        train_alert_rate[level] = sum(
            1 for row in rows if row.is_alert
        ) / len(rows)

        levels[level] = {
            "window_seconds": window_sec,
            "hop_seconds": hop_sec,
            "min_events": min_events,
            "threshold": threshold,
            "fp_budget_per_day": fp_budget_per_day,
            "calibration_windows": len(snapshots),
            "guard_windows": len(eligible),
            "components": components,
            "heuristic": calibrator_heuristic.summary(fp_budget_per_day),
        }
        if calibrator_iforest is not None:
            levels[level]["iforest"] = calibrator_iforest.summary(
                fp_budget_per_day
            )
        if calibrator_novelty is not None:
            levels[level]["novelty"] = calibrator_novelty.summary(
                fp_budget_per_day
            )
        calibration[f"{level}_threshold"] = threshold
        calibration[f"{level}_window_seconds"] = float(window_sec)
        calibration[f"{level}_hop_seconds"] = float(hop_sec)
        calibration[f"{level}_guard_windows"] = float(len(eligible))
        for key, value in calibrator_heuristic.summary(
            fp_budget_per_day
        ).items():
            calibration[f"{level}_heuristic_{key}"] = value
        if calibrator_iforest is not None:
            for key, value in calibrator_iforest.summary(
                fp_budget_per_day
            ).items():
                calibration[f"{level}_iforest_{key}"] = value
        if calibrator_novelty is not None:
            for key, value in calibrator_novelty.summary(
                fp_budget_per_day
            ).items():
                calibration[f"{level}_novelty_{key}"] = value

        calibrators[level] = tuple(
            calibrator
            for calibrator in (
                calibrator_heuristic,
                calibrator_iforest,
                calibrator_novelty,
            )
            if calibrator is not None
        )

    metadata = ModelMetadata(
        model_name=(
            BEACON_MODEL_NAME if scorecard else BEACON_MODEL_NAME_HEURISTIC
        ),
        version=BEACON_MODEL_VERSION,
        created_at=datetime.now(timezone.utc),
        stage="staging",
        feature_set_version=BEACON_FEATURE_SET_VERSION,
        features=list(BEACON_FEATURE_NAMES),
        threshold=float(levels[LEVEL_ORDER[-1]]["threshold"]),
        normalization={},
        scorer=scorer,
        calibration=calibration,
        training={
            "runs": [run.run_id for run, _ in train_runs],
            "windows": len(train_snapshots[IFOREST_LEVEL]),
            "calibration_runs": [run.run_id for run, _ in calibration_runs],
            "calibration_windows": sum(
                int(info["calibration_windows"])
                for info in levels.values()
            ),
            "min_events": min_events,
            "fp_budget_per_day": fp_budget_per_day,
            "levels": levels,
            "components": components,
            "iforest_level": IFOREST_LEVEL if scorecard else None,
            "iforest_features": (
                list(BEACON_IFOREST_FEATURES) if scorecard else []
            ),
            "iforest_trees": IFOREST_TREES if scorecard else None,
            "allowlist": {
                "rule": (
                    "periodic_service >= 0.5 or "
                    f"dst_source_fanout >= {BEACON_ALLOWLIST_FANOUT}"
                ),
                "periodic_services": sorted(
                    f"{proto}/{port}"
                    for proto, port in BEACON_PERIODIC_SERVICES
                ),
                "score_multiplier": BEACON_ALLOWLIST_MULTIPLIER,
                "popularity_source": "train",
                "source": (
                    "spec §5.3 allowlist (NTP/NetBIOS/DNS/mDNS/SSDP/LLMNR); "
                    "destination fanout counts distinct originators in the "
                    "train baseline (BAYWATCH-style popularity)"
                ),
            },
            "seed": seed,
        },
        metrics={
            f"{level}_train_alert_rate": rate
            for level, rate in train_alert_rate.items()
        },
        owner="team-ndr",
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    if iforest is not None:
        joblib.dump(iforest, out_dir / "iforest.joblib")
    for level, trio in calibrators.items():
        trio[0].save(out_dir / f"calibration_{level}_heuristic.npz")
        if len(trio) > 1:
            trio[1].save(out_dir / f"calibration_{level}_iforest.npz")
            trio[2].save(out_dir / f"calibration_{level}_novelty.npz")
    save_profile(profile, out_dir / "baseline.json")
    (out_dir / "metadata.json").write_text(
        metadata.model_dump_json(indent=2), encoding="utf-8"
    )
    return metadata
