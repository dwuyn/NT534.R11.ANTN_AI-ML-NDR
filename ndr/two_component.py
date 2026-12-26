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
IFOREST_SCORER = "iforest"
COMPONENTS = 2
#: Version string stamped into rule-free ML artifacts. Legacy lab heuristics
#: and guarded calibration never carry this marker.
ML_ONLY_CONTRACT = "zeek-ml-v1"
ML_ONLY_DETECTORS = ("D1", "D2", "D3", "D5", "D6", "D7")
#: Feature names that copied a heuristic/rule predicate instead of measuring
#: behaviour. They are excluded from the learned-only contract together with
#: every ``l0_*`` rule-log column.
#: D2's learned contract is the failure-destination shape only.  The legacy
#: ratios, entropies, rate and interval terms let a benign client retrying a
#: dead service outscore real scans after conformal calibration; the distinct
#: failed (host, port) counts keep the boundary on the scan shape itself.
_ML_ONLY_SELECTED_FEATURES = {
    "D2": (
        "scan_failed_targets",
        "scan_failed_hosts",
        "scan_failed_ports",
    ),
}
_ML_ONLY_EXCLUDED_FEATURES = {
    "D2": frozenset({"scan_trw_alert"}),
    "D3": frozenset({"auth_success_after_burst"}),
    "D5": frozenset(),
    "D6": frozenset(
        {
            "admin_connect",
            "dcom_activate",
            "psexec_pipe",
            "psexec_chain",
            "exec_without_write",
        }
    ),
    "D7": frozenset({"tunnel_score"}),
}
#: D2/D3 do not use the 30 min - 6 h look-back. Attack captures are cut to a few
#: minutes, so the models learned "short history" instead of the attack and
#: missed every one that ran inside normal traffic.
_NO_LOOK_BACK = frozenset({"D2", "D3"})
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
    # Names given to promoted ML bundles; the ones above predate the ML scorer.
    "scan_ml": "D2",
    "brute_ml": "D3",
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


def ml_only_features(detector: str) -> tuple[str, ...]:
    """Behavior-only feature list of the rule-free ``zeek-ml-v1`` contract.

    ``l0_*`` (Zeek notices/Suricata alerts/heuristic score) and features that
    copied fixed rule predicates are excluded: only behaviour counters/ratios,
    long-window aggregates and the detector's entity window remain.
    """

    if detector == "D1":
        from ndr.features.conn import FEATURE_NAMES

        return tuple(FEATURE_NAMES)
    if detector not in _ML_ONLY_EXCLUDED_FEATURES:
        raise ValueError(
            f"detector {detector!r} has no {ML_ONLY_CONTRACT} feature contract"
        )
    selected = _ML_ONLY_SELECTED_FEATURES.get(detector)
    excluded = _ML_ONLY_EXCLUDED_FEATURES[detector]
    return tuple(
        name
        for name in detector_features(detector)
        if (selected is None or name in selected)
        and not name.startswith("l0_")
        and name not in excluded
        and not (detector in _NO_LOOK_BACK and name.startswith("lw"))
    )


def restrict_snapshot_features(
    snapshots: Sequence[FeatureSnapshot], features: Sequence[str]
) -> list[FeatureSnapshot]:
    """Return snapshots carrying only the contract's declared features."""

    names = list(features)
    restricted: list[FeatureSnapshot] = []
    for snapshot in snapshots:
        missing = [name for name in names if name not in snapshot.features]
        if missing:
            raise ValueError(
                f"snapshot {snapshot.snapshot_id} is missing feature(s) "
                f"{missing} required by the {ML_ONLY_CONTRACT} contract"
            )
        restricted.append(
            snapshot.model_copy(
                update={
                    "features": {
                        name: float(snapshot.features[name]) for name in names
                    }
                }
            )
        )
    return restricted


def _require_ml_profile_version(profile, path: Path) -> None:
    version = getattr(profile, "feature_set_version", None)
    if version != ML_ONLY_CONTRACT:
        raise ValueError(
            f"{path}: reference profile feature_set_version {version!r} "
            f"!= {ML_ONLY_CONTRACT!r}; refusing a profile from another contract"
        )


def _require_calibration_files(
    model_dir: Path,
    detector: str,
    m: int,
    levels: Sequence[str | None],
) -> None:
    for level in levels:
        required = [iforest_filename(level), calibration_iforest_filename(level)]
        if m == 2:
            required.extend(
                [
                    supervised_filename(level),
                    calibration_supervised_filename(level),
                ]
            )
        for name in required:
            path = model_dir / name
            if not path.is_file() or path.stat().st_size == 0:
                raise ValueError(
                    f"{model_dir}: missing or empty component artifact "
                    f"{name} required for {detector} m={m}"
                )


def _ml_only_levels(metadata: ModelMetadata, detector: str) -> tuple[int, tuple[str | None, ...]]:
    calibration = metadata.calibration
    levels = component_levels(detector) or (None,)
    raw_m = calibration.get("m")
    if isinstance(raw_m, bool) or not isinstance(raw_m, (int, float)):
        raise ValueError(
            f"{detector}: {ML_ONLY_CONTRACT} calibration has no numeric m"
        )
    m = int(raw_m)
    if m not in (1, 2) or float(raw_m) != float(m):
        raise ValueError(f"{detector}: calibration m must be 1 or 2, got {raw_m!r}")
    if detector == "D5":
        level_info = calibration.get("levels")
        if not isinstance(level_info, dict) or set(level_info) != set(levels):
            raise ValueError(
                f"D5 calibration levels must be {list(levels)}, got "
                f"{sorted(level_info) if isinstance(level_info, dict) else level_info!r}"
            )
        for level in levels:
            info = level_info[level]
            if not isinstance(info, dict) or "alpha" not in info:
                raise ValueError(f"D5 level {level!r} calibration has no alpha")
    elif not isinstance(calibration.get("alpha"), (int, float)):
        raise ValueError(f"{detector}: calibration has no alpha")
    return m, levels


def validate_ml_only(model_dir: Path, metadata: ModelMetadata) -> None:
    """Validate a versioned, rule-free ``zeek-ml-v1`` model bundle.

    Rejects unmarked legacy artifacts even when a caller stamped the marker:
    the feature-contract version, exact feature list, scorer, per-level
    calibration metadata, reference profile versions and the actual component
    files must all agree with the new contract.
    """

    model_dir = Path(model_dir)
    if metadata.training.get("ml_contract") != ML_ONLY_CONTRACT:
        raise ValueError(
            f"{model_dir}: training.ml_contract="
            f"{metadata.training.get('ml_contract')!r} != {ML_ONLY_CONTRACT!r}"
        )
    try:
        detector = detector_from_metadata(metadata)
    except ValueError as exc:
        raise ValueError(f"{model_dir}: {exc}") from exc
    if detector not in ML_ONLY_DETECTORS:
        raise ValueError(
            f"{model_dir}: detector {detector!r} is not in {ML_ONLY_CONTRACT}"
        )
    recorded = metadata.training.get("detector")
    if recorded is not None and recorded != detector:
        raise ValueError(
            f"{model_dir}: training.detector {recorded!r} != model_name's "
            f"{detector!r}"
        )
    try:
        model_detector = detector_for_model_name(metadata.model_name)
    except ValueError:
        model_detector = None
    if model_detector is not None and model_detector != detector:
        raise ValueError(
            f"{model_dir}: model_name {metadata.model_name!r} is NOT "
            f"{detector} ({model_detector})"
        )
    if metadata.feature_set_version != ML_ONLY_CONTRACT:
        raise ValueError(
            f"{model_dir}: feature_set_version "
            f"{metadata.feature_set_version!r} != {ML_ONLY_CONTRACT!r}"
        )
    expected = list(ml_only_features(detector))
    if list(metadata.features) != expected:
        raise ValueError(
            f"{model_dir}: feature list differs from the {ML_ONLY_CONTRACT} "
            f"contract for {detector}"
        )
    if any(name.startswith("l0_") for name in metadata.features):
        raise ValueError(f"{model_dir}: rule-log features are not allowed")

    if detector == "D1":
        if metadata.scorer != IFOREST_SCORER:
            raise ValueError(
                f"{model_dir}: D1 scorer {metadata.scorer!r} must be "
                f"{IFOREST_SCORER!r}"
            )
        raw_m = metadata.calibration.get("m", 1.0)
        if raw_m != 1 and raw_m != 1.0:
            raise ValueError(f"{model_dir}: D1 calibration m must be 1")
        for name in ("model.joblib", "baseline.json", "calibration.npz"):
            path = model_dir / name
            if not path.is_file() or path.stat().st_size == 0:
                raise ValueError(f"{model_dir}: missing or empty artifact {name}")
        from ndr.features.baseline import load_profile

        _require_ml_profile_version(
            load_profile(model_dir / "baseline.json"),
            model_dir / "baseline.json",
        )
        return

    m, levels = _ml_only_levels(metadata, detector)
    valid_scorers = (TWO_COMPONENT_SCORER,) if m == 2 else (
        TWO_COMPONENT_SCORER,
        IFOREST_SCORER,
    )
    if metadata.scorer not in valid_scorers:
        raise ValueError(
            f"{model_dir}: scorer {metadata.scorer!r} does not match "
            f"calibration m={m}; expected one of {list(valid_scorers)}"
        )
    _require_calibration_files(model_dir, detector, m, levels)
    if not (0.0 < float(metadata.threshold) <= 1.0):
        raise ValueError(f"{model_dir}: threshold must be in (0, 1]")

    if detector in ("D2", "D3", "D5"):
        profile_path = model_dir / "baseline.json"
        if not profile_path.is_file():
            raise ValueError(f"{model_dir}: missing baseline.json")
        if detector == "D3":
            from ndr.features.brute import load_brute_profile

            _require_ml_profile_version(
                load_brute_profile(profile_path), profile_path
            )
        else:
            from ndr.features.baseline import load_profile

            _require_ml_profile_version(
                load_profile(profile_path), profile_path
            )
        if detector == "D5":
            from ndr.features.baseline import load_profile

            popular_path = model_dir / "popularity.json"
            if popular_path.is_file():
                _require_ml_profile_version(
                    load_profile(popular_path), popular_path
                )
    elif detector == "D6":
        from ndr.features.lateral import load_lateral_profile

        profile_path = model_dir / "lateral_baseline.json"
        if not profile_path.is_file():
            raise ValueError(f"{model_dir}: missing lateral_baseline.json")
        _require_ml_profile_version(
            load_lateral_profile(profile_path), profile_path
        )
    elif detector == "D7":
        from ndr.features.dns_baseline import load_dns_profile

        profile_path = model_dir / "dns_baseline.json"
        if not profile_path.is_file():
            raise ValueError(f"{model_dir}: missing dns_baseline.json")
        _require_ml_profile_version(load_dns_profile(profile_path), profile_path)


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


def _live_emission_guard(detector: str, metadata: ModelMetadata):
    """Optional lab emission gate enabled by ``live_emission_guard`` metadata.

    The ml-only contract normally scores every window without guards.  The
    deployed D5-D7 bundles opt in to the detector's low-cost emission gate so
    cold-start windows with a single DNS query or connection cannot alert
    before enough behaviour exists; D2/D3 and ml-only fixtures stay unguarded.
    """

    if (
        not metadata.training.get("live_emission_guard")
        or detector not in ("D5", "D6", "D7")
    ):
        return None
    if detector == "D5":
        from ndr.features.heuristics import beacon_guard

        return beacon_guard
    if detector == "D7":
        from ndr.features.heuristics import dns_guard

        return dns_guard
    fields = (
        "service_binary_write_count",
        "svc_creation_count",
        "task_creation_count",
        "wmi_exec_count",
        "wmi_event_count",
        "atsvc_count",
    )
    return lambda features: any(
        float(features.get(name, 0.0)) > 0.0 for name in fields
    )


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
    if any(model_dir.glob("supervised_*.joblib")):
        return True
    # A rule-free m=1 Isolation-Forest fallback is owned by this scorer too.
    metadata_path = model_dir / "metadata.json"
    if metadata_path.is_file() and (
        (model_dir / IFOREST_FILE).is_file()
        or any(model_dir.glob("iforest_*.joblib"))
    ):
        try:
            metadata = ModelMetadata.model_validate_json(
                metadata_path.read_text(encoding="utf-8")
            )
        except Exception:
            return False
        if metadata.training.get("ml_contract") == ML_ONLY_CONTRACT and (
            metadata.calibration.get("m") == 1
        ):
            return True
    return False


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
    iforest_only: bool = False,
) -> list[DetectionEvent]:
    """Score snapshots with one component pair of a persisted model dir.

    ``budget`` re-derives the level threshold from the stored benign
    calibrator at a different FP/day budget (the evaluation's matched-budget
    arm); the trained threshold is used when it is ``None``.

    ``iforest_only`` scores the Isolation Forest component alone with an
    independent ``m = 1`` conformal threshold. It is a diagnostic for
    ``zeek-ml-v1`` bundles; a packaged deployment fallback selects m=1 through
    its metadata (``calibration.m == 1``), never through a runtime heuristic.
    """

    model_dir = Path(model_dir)
    metadata = ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )
    ml_only = metadata.training.get("ml_contract") == ML_ONLY_CONTRACT
    if ml_only:
        validate_ml_only(model_dir, metadata)
        detector = detector_from_metadata(metadata)
        expected = list(ml_only_features(detector))
        m, _ = _ml_only_levels(metadata, detector)
    else:
        if iforest_only:
            raise ValueError(
                f"{model_dir}: iforest_only is only supported for "
                f"{ML_ONLY_CONTRACT} bundles"
            )
        if metadata.scorer != TWO_COMPONENT_SCORER:
            raise ValueError(
                f"{model_dir}: scorer {metadata.scorer!r} is not "
                f"{TWO_COMPONENT_SCORER!r}"
            )
        detector = detector_from_metadata(metadata)
        expected = list(detector_features(detector))
        m = COMPONENTS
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

    if ml_only:
        live_guard = _live_emission_guard(detector, metadata)
        eligible = (
            [True] * len(snapshots)
            if live_guard is None
            else [live_guard(snapshot.features) for snapshot in snapshots]
        )
        use_iforest_only = iforest_only or m == 1
        if use_iforest_only:
            iforest = joblib.load(model_dir / iforest_filename(level))
            calibrator_iforest = BenignCalibrator.load(
                model_dir / calibration_iforest_filename(level)
            )
            matrix = feature_matrix(snapshots, expected)
            ids = [snapshot.snapshot_id for snapshot in snapshots]
            p_values = calibrator_iforest.p_values(
                iforest_raw_scores(iforest, matrix), ids
            )
            threshold = _level_threshold(metadata, level)
            if budget is not None:
                threshold = calibrator_iforest.threshold(
                    budget, components=1
                )
            elif iforest_only and m == 2:
                stored_budget = metadata.training.get("fp_budget_per_day")
                if (
                    isinstance(stored_budget, (int, float))
                    and not isinstance(stored_budget, bool)
                    and np.isfinite(stored_budget)
                    and stored_budget > 0
                ):
                    threshold = calibrator_iforest.threshold(
                        float(stored_budget), components=1
                    )
            rows = score_rows(
                calibrator_iforest,
                p_values,
                threshold,
                eligible,
            )
            supervised = None
            model_type = (
                "anomaly"
                if iforest_only and m == 2
                else "classification"
            )
            model_name = (
                f"{metadata.model_name}-iforest"
                if iforest_only and m == 2
                else metadata.model_name
            )
        else:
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
            rows = score_rows(
                calibrator_supervised,
                p_combined,
                threshold,
                eligible,
                beyond,
            )
            model_type = "classification"
            model_name = metadata.model_name
    else:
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
        guard = event_guard(
            detector, min_events=metadata.training.get("min_events")
        )
        rows = score_rows(
            calibrator_supervised,
            p_combined,
            threshold,
            [guard(snapshot.features) for snapshot in snapshots],
            beyond,
        )
        model_type = "classification"
        model_name = metadata.model_name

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
                    name=model_name,
                    version=metadata.version,
                    type=model_type,
                ),
                score=row.score,
                threshold=threshold,
                is_alert=row.is_alert,
                top_features=(
                    _top_features(supervised, snapshot, expected)
                    if supervised is not None
                    else []
                ),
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
    ml_only = metadata.training.get("ml_contract") == ML_ONLY_CONTRACT
    if ml_only:
        if detector not in ML_ONLY_DETECTORS or detector == "D1":
            raise ValueError(
                f"detector {detector!r} has no {ML_ONLY_CONTRACT} snapshot builder"
            )
        if metadata.feature_set_version != ML_ONLY_CONTRACT:
            raise ValueError(
                f"{model_dir}: feature_set_version "
                f"{metadata.feature_set_version!r} != {ML_ONLY_CONTRACT!r}"
            )
        expected_features = list(ml_only_features(detector))
        if list(metadata.features) != expected_features:
            raise ValueError(
                f"{model_dir}: feature list differs from the {ML_ONLY_CONTRACT} "
                f"contract for {detector}"
            )
        metadata = metadata.model_copy(
            update={
                "training": {
                    **metadata.training,
                    "min_events": 1,
                    "window_seconds": int(
                        metadata.training.get("window_seconds", 300)
                    ),
                    "levels": {
                        level: {
                            **info,
                            "min_events": 1,
                        }
                        for level, info in (
                            metadata.training.get("levels") or {}
                        ).items()
                        if isinstance(info, dict)
                    }
                    or metadata.training.get("levels"),
                }
            }
        )
    from ndr.features.layer0 import Layer0Index

    layer0 = None if ml_only else Layer0Index.from_run_dir(run_dir)
    training = metadata.training

    def _finish(snapshots: list[FeatureSnapshot]) -> list[FeatureSnapshot]:
        if not ml_only:
            return snapshots
        return restrict_snapshot_features(snapshots, metadata.features)

    if detector == "D2":
        from ndr.features.baseline import load_profile
        from ndr.features.scan import (
            SCAN_MIN_EVENTS,
            SCAN_WINDOW_SECONDS,
            build_scan_snapshots,
        )
        from ndr.zeek import iter_conn_jsonl

        profile = load_profile(model_dir / "baseline.json")
        if ml_only:
            _require_ml_profile_version(profile, model_dir / "baseline.json")
        return _finish(
            build_scan_snapshots(
                iter_conn_jsonl(run_dir / "conn.jsonl"),
                profile,
                min_events=int(training.get("min_events", SCAN_MIN_EVENTS)),
                window_sec=int(
                    training.get("window_seconds", SCAN_WINDOW_SECONDS)
                ),
                layer0=layer0,
            )
        )

    if detector == "D3":
        from ndr.features.brute import (
            BRUTE_MIN_EVENTS,
            BRUTE_WINDOW_SECONDS,
            build_brute_snapshots,
            load_auth_records,
            load_brute_profile,
        )

        profile = load_brute_profile(model_dir / "baseline.json")
        if ml_only:
            _require_ml_profile_version(profile, model_dir / "baseline.json")
        return _finish(
            build_brute_snapshots(
                load_auth_records(run_dir, include_unresolved=ml_only),
                profile,
                min_events=int(training.get("min_events", BRUTE_MIN_EVENTS)),
                window_sec=int(
                    training.get("window_seconds", BRUTE_WINDOW_SECONDS)
                ),
                layer0=layer0,
            )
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
        if ml_only:
            _require_ml_profile_version(
                load_profile(model_dir / "baseline.json"),
                model_dir / "baseline.json",
            )
            if popularity_baseline is not None:
                _require_ml_profile_version(
                    popularity_baseline, model_dir / "popularity.json"
                )
        level_info = training.get("levels", {}).get(level)
        if not isinstance(level_info, dict):
            raise ValueError(
                f"{model_dir}: metadata has no D5 level {level!r}"
            )
        return _finish(
            build_beacon_snapshots(
                list(iter_conn_jsonl(run_dir / "conn.jsonl")),
                load_profile(model_dir / "baseline.json"),
                min_events=int(level_info.get("min_events", 8)),
                window_sec=int(level_info["window_seconds"]),
                hop_sec=int(level_info["hop_seconds"]),
                level=level,
                popularity_baseline=popularity_baseline,
                layer0=layer0,
            )
        )

    if detector == "D6":
        from ndr.features.lateral import (
            LATERAL_MIN_EVENTS,
            LATERAL_WINDOW_SECONDS,
            build_lateral_snapshots,
            load_lateral_events,
            load_lateral_profile,
        )

        profile = load_lateral_profile(model_dir / "lateral_baseline.json")
        if ml_only:
            _require_ml_profile_version(
                profile, model_dir / "lateral_baseline.json"
            )
        return _finish(
            build_lateral_snapshots(
                load_lateral_events(run_dir),
                profile,
                min_events=int(training.get("min_events", LATERAL_MIN_EVENTS)),
                window_sec=int(
                    training.get("window_seconds", LATERAL_WINDOW_SECONDS)
                ),
                layer0=layer0,
            )
        )

    if detector == "D7":
        from ndr.features.dns import (
            DNS_MIN_EVENTS,
            DNS_WINDOW_SECONDS,
            build_dns_snapshots,
        )
        from ndr.features.dns_baseline import load_dns_profile
        from ndr.zeek import iter_dns_jsonl

        profile = load_dns_profile(model_dir / "dns_baseline.json")
        if ml_only:
            _require_ml_profile_version(
                profile, model_dir / "dns_baseline.json"
            )
        resolvers: Collection[str] = tuple(
            str(host) for host in (training.get("resolvers") or ())
        )
        return _finish(
            build_dns_snapshots(
                list(iter_dns_jsonl(run_dir / "dns.jsonl")),
                profile,
                min_events=int(training.get("min_events", DNS_MIN_EVENTS)),
                window_sec=int(
                    training.get("window_seconds", DNS_WINDOW_SECONDS)
                ),
                resolvers=resolvers,
                layer0=layer0,
            )
        )

    raise ValueError(f"detector {detector!r} has no two-component snapshot builder")
