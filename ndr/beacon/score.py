"""Score beacon host-pair windows at the suspicion and confirmed levels."""

from __future__ import annotations

from pathlib import Path

import joblib
from ndr.anomaly.train import discover_runs
from ndr.beacon.model import (
    anomaly_raw,
    component_contributions,
    top_features,
)
from ndr.beacon.train import (
    BEACON_SCORER_HEURISTIC,
    BEACON_SCORER_SCORECARD,
    LEVEL_ORDER,
    heuristic_raw_scores,
    iforest_matrix,
    novelty_raw_scores,
)
from ndr.contracts import (
    DetectionEvent,
    ModelInfo,
    ModelMetadata,
    RuleInfo,
)
from ndr.features.baseline import load_profile
from ndr.features.beacon import (
    BEACON_FEATURE_NAMES,
    BEACON_FEATURE_SET_VERSION,
    build_beacon_snapshots,
)
from ndr.features.calibration import (
    BenignCalibrator,
    combined_component_p_values,
    score_rows,
)
from ndr.features.heuristics import (
    beacon_contributions,
    beacon_guard,
    beacon_novelty_contributions,
    contribution_vector,
)
from ndr.features.layer0 import Layer0Index
from ndr.features.windows import BEACON_MIN_EVENTS
from ndr.zeek import iter_conn_jsonl


def score_beacon(
    input_dir: Path, model_dir: Path, out_path: Path
) -> list[DetectionEvent]:
    metadata = ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )
    if metadata.feature_set_version != BEACON_FEATURE_SET_VERSION:
        raise ValueError(
            f"model feature_set_version {metadata.feature_set_version} "
            f"!= {BEACON_FEATURE_SET_VERSION}"
        )
    if list(metadata.features) != list(BEACON_FEATURE_NAMES):
        raise ValueError("model feature order does not match BEACON_FEATURE_NAMES")

    baseline = load_profile(model_dir / "baseline.json")
    # Recalibration writes the target benign baseline here so the
    # destination-popularity allowlist follows the deployment environment;
    # models trained but not recalibrated use their public baseline.
    popularity_path = model_dir / "popularity.json"
    popularity = (
        load_profile(popularity_path) if popularity_path.is_file() else None
    )
    scorecard = metadata.scorer == BEACON_SCORER_SCORECARD
    if metadata.scorer not in {
        BEACON_SCORER_SCORECARD,
        BEACON_SCORER_HEURISTIC,
    }:
        raise ValueError(f"unknown D5 scorer {metadata.scorer!r}")
    iforest = joblib.load(model_dir / "iforest.joblib") if scorecard else None
    if "levels" not in metadata.training:
        raise ValueError(
            "model metadata has no per-level calibration; retrain D5"
        )
    levels = metadata.training["levels"]
    if set(levels) != set(LEVEL_ORDER):
        raise ValueError(
            f"model levels {sorted(levels)} != {sorted(LEVEL_ORDER)}"
        )
    calibrators = {
        level: (
            (
                BenignCalibrator.load(
                    model_dir / f"calibration_{level}_heuristic.npz"
                ),
                BenignCalibrator.load(
                    model_dir / f"calibration_{level}_iforest.npz"
                ),
                BenignCalibrator.load(
                    model_dir / f"calibration_{level}_novelty.npz"
                ),
            )
            if scorecard
            else (
                BenignCalibrator.load(
                    model_dir / f"calibration_{level}_heuristic.npz"
                ),
            )
        )
        for level in LEVEL_ORDER
    }
    min_events = int(
        metadata.training.get("min_events", BEACON_MIN_EVENTS)
    )

    events: list[DetectionEvent] = []
    for _, conn_path in discover_runs(input_dir):
        records = list(iter_conn_jsonl(conn_path))
        layer0 = Layer0Index.from_run_dir(conn_path.parent)
        for level in LEVEL_ORDER:
            spec = levels[level]
            window_sec = int(spec["window_seconds"])
            hop_sec = int(spec["hop_seconds"])
            threshold = float(spec["threshold"])
            snapshots = build_beacon_snapshots(
                records,
                baseline,
                min_events=min_events,
                window_sec=window_sec,
                hop_sec=hop_sec,
                level=level,
                popularity_baseline=popularity,
                layer0=layer0,
            )
            if not snapshots:
                continue
            ids = [snapshot.snapshot_id for snapshot in snapshots]
            calibrator_heuristic = calibrators[level][0]
            if scorecard:
                matrix = iforest_matrix(snapshots)
                calibrator_novelty = calibrators[level][2]
                p_values, beyond_benign_range = combined_component_p_values(
                    calibrators[level],
                    (
                        heuristic_raw_scores(snapshots),
                        anomaly_raw(iforest, matrix),
                        novelty_raw_scores(snapshots),
                    ),
                    ids,
                )
            else:
                calibrator_novelty = None
                p_values = calibrator_heuristic.p_values(
                    heuristic_raw_scores(snapshots), ids
                )
                beyond_benign_range = None
            rows = score_rows(
                calibrator_heuristic,
                p_values,
                threshold,
                [beacon_guard(snapshot.features) for snapshot in snapshots],
                beyond_benign_range,
            )

            for snapshot, row in zip(snapshots, rows):
                components = {
                    "heuristic": beacon_contributions(snapshot.features)
                }
                ranges = {"heuristic": calibrator_heuristic.raw_range}
                if calibrator_novelty is not None:
                    components["novelty"] = beacon_novelty_contributions(
                        snapshot.features
                    )
                    ranges["novelty"] = calibrator_novelty.raw_range
                contribution = contribution_vector(
                    component_contributions(components, ranges),
                    BEACON_FEATURE_NAMES,
                )
                events.append(
                    DetectionEvent(
                        timestamp=snapshot.window.end,
                        rule=RuleInfo(
                            id="NDR-ML-BEACON-001",
                            name="ML C2 Beaconing",
                            version=metadata.version,
                        ),
                        model=ModelInfo(
                            name=metadata.model_name,
                            version=metadata.version,
                            type="scorecard" if scorecard else "classification",
                        ),
                        score=row.score,
                        threshold=threshold,
                        is_alert=row.is_alert,
                        top_features=top_features(
                            snapshot,
                            baseline,
                            contribution,
                            BEACON_FEATURE_NAMES,
                        ),
                        entity=snapshot.entity,
                        window=snapshot.window,
                        uids=list(snapshot.context.get("uids", [])),
                        snapshot_id=snapshot.snapshot_id,
                        rarity=row.rarity,
                    )
                )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(event.model_dump_json() + "\n")
    return events
