"""Score DNS windows with the D7 LightGBM + heuristic combination."""

from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np

from ndr.anomaly.train import discover_runs
from ndr.beacon.model import shap_matrix, top_features
from ndr.contracts import DetectionEvent, ModelInfo, ModelMetadata, RuleInfo
from ndr.dns.train import heuristic_raw_scores
from ndr.features.calibration import (
    BenignCalibrator,
    combined_component_p_values,
    score_rows,
)
from ndr.features.dns import (
    DNS_FEATURE_NAMES,
    DNS_FEATURE_SET_VERSION,
    DNS_LGBM_FEATURES,
    build_dns_snapshots,
)
from ndr.features.dns_baseline import load_dns_profile
from ndr.features.heuristics import (
    contribution_vector,
    dns_contributions,
    dns_guard,
)
from ndr.features.layer0 import Layer0Index
from ndr.features.lgbm import raw_scores
from ndr.features.windows import DNS_MIN_EVENTS
from ndr.zeek import iter_dns_jsonl


def score_dns(
    input_dir: Path, model_dir: Path, out_path: Path
) -> list[DetectionEvent]:
    metadata = ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )
    if metadata.feature_set_version != DNS_FEATURE_SET_VERSION:
        raise ValueError(
            f"model feature_set_version {metadata.feature_set_version} "
            f"!= {DNS_FEATURE_SET_VERSION}"
        )
    if list(metadata.features) != list(DNS_LGBM_FEATURES):
        raise ValueError("model feature order does not match DNS_LGBM_FEATURES")

    baseline = load_dns_profile(model_dir / "dns_baseline.json")
    heuristic_only = metadata.scorer == "heuristic"
    if heuristic_only:
        calibrator_heuristic = BenignCalibrator.load(
            model_dir / "calibration_heuristic.npz"
        )
        lgbm = calibrator_lgbm = None
    else:
        lgbm = joblib.load(model_dir / "lgbm.joblib")
        calibrator_lgbm = BenignCalibrator.load(
            model_dir / "calibration_lgbm.npz"
        )
        calibrator_heuristic = BenignCalibrator.load(
            model_dir / "calibration_heuristic.npz"
        )
    min_events = int(metadata.training.get("min_events", DNS_MIN_EVENTS))
    resolvers = tuple(
        str(host) for host in (metadata.training.get("resolvers") or ())
    )

    events: list[DetectionEvent] = []
    for _, dns_path in discover_runs(input_dir, "dns.jsonl"):
        snapshots = build_dns_snapshots(
            list(iter_dns_jsonl(dns_path)),
            baseline,
            min_events=min_events,
            resolvers=resolvers,
            layer0=Layer0Index.from_run_dir(dns_path.parent),
        )
        if not snapshots:
            continue
        ids = [snapshot.snapshot_id for snapshot in snapshots]
        top_names = DNS_FEATURE_NAMES if heuristic_only else DNS_LGBM_FEATURES
        if heuristic_only:
            raw = heuristic_raw_scores(snapshots)
            rows = score_rows(
                calibrator_heuristic,
                calibrator_heuristic.p_values(raw, ids),
                metadata.threshold,
                [dns_guard(snapshot.features, min_unique=min_events) for snapshot in snapshots],
            )
            contributions = [
                contribution_vector(
                    dns_contributions(snapshot.features), DNS_FEATURE_NAMES
                )
                for snapshot in snapshots
            ]
        else:
            matrix = np.asarray(
                [
                    [snapshot.features[name] for name in DNS_LGBM_FEATURES]
                    for snapshot in snapshots
                ],
                dtype=float,
            )
            p_values, beyond_benign_range = combined_component_p_values(
                (calibrator_lgbm, calibrator_heuristic),
                (raw_scores(lgbm, matrix), heuristic_raw_scores(snapshots)),
                ids,
            )
            rows = score_rows(
                calibrator_lgbm,
                p_values,
                metadata.threshold,
                [dns_guard(snapshot.features, min_unique=min_events) for snapshot in snapshots],
                beyond_benign_range,
            )
            contributions = shap_matrix(lgbm, matrix)

        for snapshot, row, contribution in zip(snapshots, rows, contributions):
            events.append(
                DetectionEvent(
                    timestamp=snapshot.window.end,
                    rule=RuleInfo(
                        id="NDR-ML-DNS-001",
                        name="ML DNS Tunneling",
                        version=metadata.version,
                    ),
                    model=ModelInfo(
                        name=metadata.model_name,
                        version=metadata.version,
                        type="classification",
                    ),
                    score=row.score,
                    threshold=metadata.threshold,
                    is_alert=row.is_alert,
                    top_features=top_features(
                        snapshot,
                        baseline,
                        contribution,
                        top_names,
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
