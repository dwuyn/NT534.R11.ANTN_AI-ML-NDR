"""Two-component lab detectors: supervised LightGBM plus Isolation Forest.

Spec §5.2 gives D2, D3, D5, D6 and D7 two components. The supervised model is
fit on the labelled lab train split; the Isolation Forest is fit on its benign
rows and refit on target benign during recalibration. Both consume exactly the
detector's full snapshot feature vector, so a model dir is self-describing
through ``metadata.features``. The components are conformally calibrated on
held-out benign windows and their p-values combine with Bonferroni's ``m = 2``
(spec §5.3); a window alerts when ``min(p_supervised, p_iforest) <= alpha / 2``.

D5 keeps its two window levels (spec §5.2): each level has its own component
pair, its own calibrators and its own ``alpha``. Other detectors use one flat
pair.
"""

from __future__ import annotations

from collections.abc import Collection, Sequence
from functools import partial
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import RobustScaler

from ndr.beacon.model import anomaly_raw
from ndr.contracts import (
    DetectionEvent,
    FeatureSnapshot,
    ModelInfo,
    ModelMetadata,
    RuleInfo,
    TopFeature,
)
from ndr.features.calibration import (
    BenignCalibrator,
    combined_component_p_values,
    score_rows,
)

TWO_COMPONENT_SCORER = "supervised+iforest"
COMPONENTS = 2
IFOREST_TREES = 200
IFOREST_SEED = 13

SUPERVISED_FILE = "supervised.joblib"
IFOREST_FILE = "iforest.joblib"
CALIBRATION_SUPERVISED_FILE = "calibration_supervised.npz"
CALIBRATION_IFOREST_FILE = "calibration_iforest.npz"

SUPERVISED_MODEL_NAME = "supervised"
IFOREST_MODEL_NAME = "iforest"

MODEL_NAMES = {
    "anomaly_iforest": "D1",
    "scan_heuristic": "D2",
    "brute_heuristic": "D3",
    "malware_heuristic": "D4",
    "beaconing_heuristic_iforest": "D5",
    "lateral_rule": "D6",
    "beaconing_heuristic": "D5",
    "dns_tunnel_lgbm": "D7",
    "dns_tunnel_heuristic": "D7",
}

_MODEL_RULES = {
    "D2": ("NDR-ML-SCAN-001", "ML Port Scan"),
    "D3": ("NDR-ML-BRUTE-001", "ML Brute Force"),
    "D5": ("NDR-ML-BEACON-001", "ML C2 Beaconing"),
    "D6": ("NDR-ML-LATERAL-001", "ML Lateral Movement"),
    "D7": ("NDR-ML-DNS-001", "ML DNS Tunneling"),
}


def detector_for_model_name(model_name: str) -> str:
    detector = MODEL_NAMES.get(model_name)
    if detector is None:
        raise ValueError(
            f"unsupported model {model_name!r}; expected one of: "
            + ", ".join(sorted(MODEL_NAMES))
        )
    return detector


def component_levels(detector: str) -> tuple[str, ...]:
    """Window levels that own a component pair; empty for flat detectors."""

    if detector == "D5":
        from ndr.features.beacon import BEACON_LEVELS

        return tuple(BEACON_LEVELS)
    return ()


def _suffix(level: str | None) -> str:
    return "" if level is None else f"_{level}"


def supervised_filename(level: str | None = None) -> str:
    return f"supervised{_suffix(level)}.joblib"


def iforest_filename(level: str | None = None) -> str:
    return f"iforest{_suffix(level)}.joblib"


def calibration_supervised_filename(level: str | None = None) -> str:
    return f"calibration{_suffix(level)}_supervised.npz"


def calibration_iforest_filename(level: str | None = None) -> str:
    return f"calibration{_suffix(level)}_iforest.npz"


def detector_features(detector: str) -> tuple[str, ...]:
    """The detector's declared feature list, in snapshot order."""

    if detector == "D2":
        from ndr.features.scan import SCAN_FEATURE_NAMES

        return SCAN_FEATURE_NAMES
    if detector == "D3":
        from ndr.features.brute import BRUTE_FEATURE_NAMES

        return BRUTE_FEATURE_NAMES
    if detector == "D5":
        from ndr.features.beacon import BEACON_FEATURE_NAMES

        return BEACON_FEATURE_NAMES
    if detector == "D6":
        from ndr.features.lateral import LATERAL_FEATURE_NAMES

        return LATERAL_FEATURE_NAMES
    if detector == "D7":
        from ndr.features.dns import DNS_FEATURE_NAMES

        return DNS_FEATURE_NAMES
    raise ValueError(f"detector {detector!r} has no two-component feature list")


def calibration_guard(detector: str, *, min_events: int | None = None):
    """Guard filter for the calibration sample, or ``None`` for all windows.

    R17b restricts the D5 and D7 calibration distributions to windows the
    emission guard would let through; a slow beacon or a one-query-per-minute
    tunnel must still be calibrated against the windows that can alert. A lab
    D7 model passes its lowered ``min_events`` (R69) so the guard matches the
    window gate that produced the model.
    """

    if detector == "D5":
        from ndr.features.heuristics import beacon_guard

        return beacon_guard
    if detector == "D7":
        from ndr.features.heuristics import dns_guard

        if min_events is None:
            return dns_guard
        return partial(dns_guard, min_unique=min_events)
    return None


def event_guard(detector: str, *, min_events: int | None = None):
    if detector == "D2":
        from ndr.features.heuristics import scan_guard

        return scan_guard
    if detector == "D3":
        from ndr.features.heuristics import brute_guard

        return brute_guard
    if detector == "D5":
        from ndr.features.heuristics import beacon_guard

        return beacon_guard
    if detector == "D6":
        from ndr.features.heuristics import lateral_guard

        return lateral_guard
    if detector == "D7":
        from ndr.features.heuristics import dns_guard

        if min_events is None:
            return dns_guard
        return partial(dns_guard, min_unique=min_events)
    raise ValueError(f"detector {detector!r} has no two-component guard")


def detector_from_metadata(metadata: ModelMetadata) -> str:
    """Read the detector id back from the model metadata."""

    detector = metadata.training.get("detector")
    if isinstance(detector, str):
        return detector
    return detector_for_model_name(metadata.model_name)


def fit_iforest(matrix: np.ndarray) -> Pipeline:
    """Fit the Isolation Forest component on benign feature rows."""

    values = np.asarray(matrix, dtype=float)
    if values.ndim != 2 or values.shape[0] == 0:
        raise ValueError("fit_iforest needs a non-empty 2-D benign matrix")
    if not np.all(np.isfinite(values)):
        raise ValueError("fit_iforest needs finite feature values")
    forest = Pipeline(
        steps=[
            ("scaler", RobustScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=IFOREST_TREES,
                    max_samples="auto",
                    contamination="auto",
                    random_state=IFOREST_SEED,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    forest.fit(values)
    return forest


def feature_matrix(
    snapshots: Sequence[FeatureSnapshot], features: Sequence[str]
) -> np.ndarray:
    return np.asarray(
        [[snapshot.features[name] for name in features] for snapshot in snapshots],
        dtype=float,
    )


def supervised_raw_scores(model, matrix: np.ndarray) -> np.ndarray:
    return np.asarray(model.predict_proba(matrix)[:, 1], dtype=float)


def iforest_raw_scores(model, matrix: np.ndarray) -> np.ndarray:
    return anomaly_raw(model, matrix)


def two_component_p_values(
    calibrator_supervised: BenignCalibrator,
    calibrator_iforest: BenignCalibrator,
    raw_supervised: np.ndarray,
    raw_iforest: np.ndarray,
    ids: Sequence[str],
) -> tuple[np.ndarray, np.ndarray]:
    """Bonferroni-combine the two conformal p-values.

    The returned p-value is ``min(1, 2 * min(p_supervised, p_iforest))``; the
    boolean marks a component that exceeds every benign calibration window.
    """

    return combined_component_p_values(
        (calibrator_supervised, calibrator_iforest),
        (raw_supervised, raw_iforest),
        ids,
    )


def has_two_component(model_dir: Path) -> bool:
    model_dir = Path(model_dir)
    if (model_dir / SUPERVISED_FILE).is_file() and (
        model_dir / IFOREST_FILE
    ).is_file():
        return True
    return any(model_dir.glob("supervised_*.joblib"))


def refuse_two_component(
    model_dir: Path, metadata: ModelMetadata, detector: str
) -> None:
    """Reject a two-component dir in a single-component legacy scorer."""

    if metadata.scorer == TWO_COMPONENT_SCORER or has_two_component(model_dir):
        raise ValueError(
            f"{detector} scorer does not support two-component models"
        )


def _level_threshold(metadata: ModelMetadata, level: str | None) -> float:
    if level is None:
        return float(metadata.threshold)
    levels = metadata.calibration.get("levels")
    if not isinstance(levels, dict) or level not in levels:
        raise ValueError(
            f"model metadata has no calibration for level {level!r}"
        )
    return 1.0 - float(levels[level]["alpha"])


def _filter_level(
    snapshots: Sequence[FeatureSnapshot],
    metadata: ModelMetadata,
    level: str,
) -> list[FeatureSnapshot]:
    tagged = [
        snapshot
        for snapshot in snapshots
        if snapshot.context.get("level") == level
    ]
    if tagged:
        return tagged
    level_info = metadata.training.get("levels", {}).get(level)
    if not isinstance(level_info, dict):
        return []
    size_sec = int(level_info["window_seconds"])
    return [
        snapshot
        for snapshot in snapshots
        if snapshot.window.size_sec == size_sec
    ]


def _top_features(
    model, snapshot: FeatureSnapshot, features: Sequence[str]
) -> list[TopFeature]:
    importances = getattr(model, "feature_importances_", None)
    if importances is None:
        return []
    order = np.argsort(np.asarray(importances, dtype=float))[::-1][:3]
    return [
        TopFeature(
            name=features[int(index)],
            value=float(snapshot.features[features[int(index)]]),
            z=0.0,
        )
        for index in order
    ]


def score_two_component(
    model_dir: Path,
    snapshots: Sequence[FeatureSnapshot],
    *,
    level: str | None = None,
    budget: float | None = None,
) -> list[DetectionEvent]:
    """Score snapshots with one component pair of a persisted model dir.

    ``budget`` re-derives the level threshold from the stored benign
    calibrator at a different FP/day budget (the evaluation's matched-budget
    arm); the trained threshold is used when it is ``None``.
    """

    model_dir = Path(model_dir)
    metadata = ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )
    if metadata.scorer != TWO_COMPONENT_SCORER:
        raise ValueError(
            f"{model_dir}: scorer {metadata.scorer!r} is not "
            f"{TWO_COMPONENT_SCORER!r}"
        )
    detector = detector_from_metadata(metadata)
    expected = list(detector_features(detector))
    if list(metadata.features) != expected:
        raise ValueError(
            f"{model_dir}: feature list differs from {detector} "
            f"{expected}; refusing to score a mismatched model"
        )
    levels = component_levels(detector)
    if levels:
        if level not in levels:
            raise ValueError(
                f"{detector} needs a component level from {list(levels)}; "
                f"got {level!r}"
            )
        snapshots = _filter_level(snapshots, metadata, level)
    elif level is not None:
        raise ValueError(f"{detector} has no levels; got level {level!r}")
    if not snapshots:
        return []

    supervised = joblib.load(model_dir / supervised_filename(level))
    iforest = joblib.load(model_dir / iforest_filename(level))
    calibrator_supervised = BenignCalibrator.load(
        model_dir / calibration_supervised_filename(level)
    )
    calibrator_iforest = BenignCalibrator.load(
        model_dir / calibration_iforest_filename(level)
    )

    matrix = feature_matrix(snapshots, expected)
    ids = [snapshot.snapshot_id for snapshot in snapshots]
    p_combined, beyond = two_component_p_values(
        calibrator_supervised,
        calibrator_iforest,
        supervised_raw_scores(supervised, matrix),
        iforest_raw_scores(iforest, matrix),
        ids,
    )
    threshold = (
        _level_threshold(metadata, level)
        if budget is None
        else calibrator_supervised.threshold(
            budget, components=COMPONENTS
        )
    )
    guard = event_guard(detector, min_events=metadata.training.get("min_events"))
    rows = score_rows(
        calibrator_supervised,
        p_combined,
        threshold,
        [guard(snapshot.features) for snapshot in snapshots],
        beyond,
    )

    rule_id, rule_name = _MODEL_RULES[detector]
    events: list[DetectionEvent] = []
    for snapshot, row in zip(snapshots, rows):
        events.append(
            DetectionEvent(
                timestamp=snapshot.window.end,
                rule=RuleInfo(
                    id=rule_id, name=rule_name, version=metadata.version
                ),
                model=ModelInfo(
                    name=metadata.model_name,
                    version=metadata.version,
                    type="classification",
                ),
                score=row.score,
                threshold=threshold,
                is_alert=row.is_alert,
                top_features=_top_features(supervised, snapshot, expected),
                entity=snapshot.entity,
                window=snapshot.window,
                uids=list(snapshot.context.get("uids", [])),
                snapshot_id=snapshot.snapshot_id,
                rarity=row.rarity,
            )
        )
    return events


def score_two_component_all_levels(
    model_dir: Path, snapshots: Sequence[FeatureSnapshot]
) -> list[DetectionEvent]:
    """Score every level of a two-component dir (both levels for D5)."""

    metadata = ModelMetadata.model_validate_json(
        (Path(model_dir) / "metadata.json").read_text(encoding="utf-8")
    )
    detector = detector_from_metadata(metadata)
    levels = component_levels(detector)
    if not levels:
        return score_two_component(model_dir, snapshots)
    events: list[DetectionEvent] = []
    for level in levels:
        events.extend(
            score_two_component(model_dir, snapshots, level=level)
        )
    return events


def snapshots_for_run(
    detector: str,
    model_dir: Path,
    run_dir: Path,
    metadata: ModelMetadata | None = None,
    *,
    level: str | None = None,
    popularity_baseline=None,
) -> list[FeatureSnapshot]:
    """Build one run's snapshots with the detector's stored model baseline."""

    model_dir = Path(model_dir)
    run_dir = Path(run_dir)
    if metadata is None:
        metadata = ModelMetadata.model_validate_json(
            (model_dir / "metadata.json").read_text(encoding="utf-8")
        )
    from ndr.features.layer0 import Layer0Index

    layer0 = Layer0Index.from_run_dir(run_dir)
    training = metadata.training

    if detector == "D2":
        from ndr.features.baseline import load_profile
        from ndr.features.scan import (
            SCAN_MIN_EVENTS,
            SCAN_WINDOW_SECONDS,
            build_scan_snapshots,
        )
        from ndr.zeek import iter_conn_jsonl

        return build_scan_snapshots(
            iter_conn_jsonl(run_dir / "conn.jsonl"),
            load_profile(model_dir / "baseline.json"),
            min_events=int(training.get("min_events", SCAN_MIN_EVENTS)),
            window_sec=int(training.get("window_seconds", SCAN_WINDOW_SECONDS)),
            layer0=layer0,
        )

    if detector == "D3":
        from ndr.features.brute import (
            BRUTE_MIN_EVENTS,
            BRUTE_WINDOW_SECONDS,
            build_brute_snapshots,
            load_auth_records,
            load_brute_profile,
        )

        return build_brute_snapshots(
            load_auth_records(run_dir),
            load_brute_profile(model_dir / "baseline.json"),
            min_events=int(training.get("min_events", BRUTE_MIN_EVENTS)),
            window_sec=int(training.get("window_seconds", BRUTE_WINDOW_SECONDS)),
            layer0=layer0,
        )

    if detector == "D5":
        from ndr.features.baseline import load_profile
        from ndr.features.beacon import (
            BEACON_LEVELS,
            build_beacon_snapshots,
        )
        from ndr.zeek import iter_conn_jsonl

        if level is None or level not in BEACON_LEVELS:
            raise ValueError(
                f"D5 snapshots need a level from {list(BEACON_LEVELS)}; "
                f"got {level!r}"
            )
        if popularity_baseline is None:
            popularity_path = model_dir / "popularity.json"
            popularity_baseline = (
                load_profile(popularity_path)
                if popularity_path.is_file()
                else None
            )
        level_info = training.get("levels", {}).get(level)
        if not isinstance(level_info, dict):
            raise ValueError(
                f"{model_dir}: metadata has no D5 level {level!r}"
            )
        return build_beacon_snapshots(
            list(iter_conn_jsonl(run_dir / "conn.jsonl")),
            load_profile(model_dir / "baseline.json"),
            min_events=int(level_info.get("min_events", 8)),
            window_sec=int(level_info["window_seconds"]),
            hop_sec=int(level_info["hop_seconds"]),
            level=level,
            popularity_baseline=popularity_baseline,
            layer0=layer0,
        )

    if detector == "D6":
        from ndr.features.lateral import (
            LATERAL_MIN_EVENTS,
            LATERAL_WINDOW_SECONDS,
            build_lateral_snapshots,
            load_lateral_events,
            load_lateral_profile,
        )

        return build_lateral_snapshots(
            load_lateral_events(run_dir),
            load_lateral_profile(model_dir / "lateral_baseline.json"),
            min_events=int(training.get("min_events", LATERAL_MIN_EVENTS)),
            window_sec=int(
                training.get("window_seconds", LATERAL_WINDOW_SECONDS)
            ),
            layer0=layer0,
        )

    if detector == "D7":
        from ndr.features.dns import (
            DNS_MIN_EVENTS,
            DNS_WINDOW_SECONDS,
            build_dns_snapshots,
        )
        from ndr.features.dns_baseline import load_dns_profile
        from ndr.zeek import iter_dns_jsonl

        resolvers: Collection[str] = tuple(
            str(host) for host in (training.get("resolvers") or ())
        )
        return build_dns_snapshots(
            list(iter_dns_jsonl(run_dir / "dns.jsonl")),
            load_dns_profile(model_dir / "dns_baseline.json"),
            min_events=int(training.get("min_events", DNS_MIN_EVENTS)),
            window_sec=int(training.get("window_seconds", DNS_WINDOW_SECONDS)),
            resolvers=resolvers,
            layer0=layer0,
        )

    raise ValueError(f"detector {detector!r} has no two-component snapshot builder")
