"""Score lateral-movement windows with the D6 rule-chain scorer."""

from __future__ import annotations

from pathlib import Path

import numpy as np

from ndr.anomaly.train import discover_runs
from ndr.beacon.model import top_features
from ndr.contracts import DetectionEvent, ModelInfo, ModelMetadata, RuleInfo
from ndr.two_component import refuse_two_component
from ndr.features.calibration import BenignCalibrator, score_rows
from ndr.features.heuristics import (
    contribution_vector,
    lateral_contributions,
    lateral_guard,
    raw_score,
)
from ndr.features.layer0 import Layer0Index
from ndr.features.lateral import (
    LATERAL_FEATURE_NAMES,
    LATERAL_FEATURE_SET_VERSION,
    LATERAL_MIN_EVENTS,
    build_lateral_snapshots,
    load_lateral_events,
    load_lateral_profile,
)


def score_lateral(
    input_dir: Path, model_dir: Path, out_path: Path
) -> list[DetectionEvent]:
    metadata = ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )
    refuse_two_component(model_dir, metadata, "D6")
    if metadata.feature_set_version != LATERAL_FEATURE_SET_VERSION:
        raise ValueError(
            f"model feature_set_version {metadata.feature_set_version} "
            f"!= {LATERAL_FEATURE_SET_VERSION}"
        )
    if list(metadata.features) != list(LATERAL_FEATURE_NAMES):
        raise ValueError(
            "model feature order does not match LATERAL_FEATURE_NAMES"
        )

    baseline = load_lateral_profile(model_dir / "lateral_baseline.json")
    calibrator = BenignCalibrator.load(model_dir / "calibration.npz")
    min_events = int(metadata.training.get("min_events", LATERAL_MIN_EVENTS))

    events: list[DetectionEvent] = []
    for _, mapping_path in discover_runs(input_dir, "smb_mapping.jsonl"):
        snapshots = build_lateral_snapshots(
            load_lateral_events(mapping_path.parent),
            baseline,
            min_events=min_events,
            layer0=Layer0Index.from_run_dir(mapping_path.parent),
        )
        if not snapshots:
            continue
        contributions = [
            lateral_contributions(snapshot.features) for snapshot in snapshots
        ]
        raw = np.asarray(
            [raw_score(row) for row in contributions], dtype=float
        )
        ids = [snapshot.snapshot_id for snapshot in snapshots]
        rows = score_rows(
            calibrator,
            calibrator.p_values(raw, ids),
            metadata.threshold,
            [lateral_guard(snapshot.features) for snapshot in snapshots],
        )

        for snapshot, contribution, row in zip(snapshots, contributions, rows):
            events.append(
                DetectionEvent(
                    timestamp=snapshot.window.end,
                    rule=RuleInfo(
                        id="NDR-ML-LATERAL-001",
                        name="ML Lateral Movement",
                        version=metadata.version,
                    ),
                    model=ModelInfo(
                        name=metadata.model_name,
                        version=metadata.version,
                        type="scorecard",
                    ),
                    score=row.score,
                    threshold=metadata.threshold,
                    is_alert=row.is_alert,
                    top_features=top_features(
                        snapshot,
                        baseline,
                        contribution_vector(contribution, LATERAL_FEATURE_NAMES),
                        LATERAL_FEATURE_NAMES,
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
