"""Refit only a model's benign calibrators on a target-environment benign set.

Spec §6.1 requires deployment thresholds to come from benign traffic of the
target environment. A model trained on public data therefore ships with a
public calibration and must be recalibrated before deployment: this module
copies the scorer artifacts unchanged, rebuilds the calibration windows with
the model's saved baseline and window defaults, refits the conformal calibrator
arrays, and records ``calibration_source = "target"`` in the metadata. D5 also
rebuilds the destination-popularity allowlist baseline from the target benign
runs (``popularity.json``) so deployment does not keep the public IP list.

It refuses, rather than silently produces a wrong threshold, when the model's
feature version/order differs from the code that would score it, when a target
run is not benign, when a target run fails QC, or when the target benign set
yields no windows or cannot resolve the FP budget.
"""

from __future__ import annotations

import shutil
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

import joblib
import numpy as np

from ndr.beacon.model import anomaly_raw
from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.dataqc import qc_run
from ndr.features.calibration import (
    BenignCalibrator,
    InsufficientBenignWindows,
    calibrate_benign,
    zero_window_floor,
)
from ndr.features.layer0 import Layer0Index
from ndr.features.windows import MIN_EVENTS, WINDOW_HOP_SECONDS, WINDOW_SECONDS
from ndr.splits import observed_days
from ndr.two_component import (
    COMPONENTS,
    IFOREST_MODEL_NAME,
    IFOREST_SCORER,
    ML_ONLY_CONTRACT,
    MODEL_NAMES,
    SUPERVISED_MODEL_NAME,
    TWO_COMPONENT_SCORER,
    calibration_guard,
    calibration_iforest_filename,
    calibration_supervised_filename,
    component_levels,
    detector_features,
    detector_for_model_name,
    feature_matrix,
    fit_iforest,
    has_two_component,
    iforest_filename,
    iforest_raw_scores,
    ml_only_features,
    snapshots_for_run,
    supervised_filename,
    supervised_raw_scores,
    validate_ml_only,
)

SUPPORTED = ", ".join(f"{name} ({detector})" for name, detector in MODEL_NAMES.items())
MANIFEST = "run.json"


def _detector(metadata: ModelMetadata) -> str:
    try:
        return detector_for_model_name(metadata.model_name)
    except ValueError as exc:
        raise ValueError(f"{exc}; expected one of: {SUPPORTED}") from exc


def _expected_contract(detector: str) -> tuple[str, tuple[str, ...]]:
    if detector == "D1":
        from ndr.features.conn import FEATURE_NAMES, FEATURE_SET_VERSION

        return FEATURE_SET_VERSION, FEATURE_NAMES
    if detector == "D2":
        from ndr.features.scan import SCAN_FEATURE_NAMES, SCAN_FEATURE_SET_VERSION

        return SCAN_FEATURE_SET_VERSION, SCAN_FEATURE_NAMES
    if detector == "D3":
        from ndr.features.brute import BRUTE_FEATURE_NAMES, BRUTE_FEATURE_SET_VERSION

        return BRUTE_FEATURE_SET_VERSION, BRUTE_FEATURE_NAMES
    if detector == "D4":
        from ndr.features.malware import (
            MALWARE_FEATURE_NAMES,
            MALWARE_FEATURE_SET_VERSION,
        )

        return MALWARE_FEATURE_SET_VERSION, MALWARE_FEATURE_NAMES
    if detector == "D5":
        from ndr.features.beacon import (
            BEACON_FEATURE_NAMES,
            BEACON_FEATURE_SET_VERSION,
        )

        return BEACON_FEATURE_SET_VERSION, BEACON_FEATURE_NAMES
    if detector == "D6":
        from ndr.features.lateral import (
            LATERAL_FEATURE_NAMES,
            LATERAL_FEATURE_SET_VERSION,
        )

        return LATERAL_FEATURE_SET_VERSION, LATERAL_FEATURE_NAMES
    from ndr.features.dns import DNS_FEATURE_SET_VERSION, DNS_LGBM_FEATURES

    return DNS_FEATURE_SET_VERSION, DNS_LGBM_FEATURES


def _check_contract(metadata: ModelMetadata, detector: str) -> None:
    version, names = _expected_contract(detector)
    if metadata.feature_set_version != version:
        raise ValueError(
            f"model {detector} feature_set_version {metadata.feature_set_version!r} "
            f"!= current {version!r}; refusing to recalibrate a mismatched scorer"
        )
    if list(metadata.features) != list(names):
        raise ValueError(
            f"model {detector} feature list differs from {detector} features; "
            "refusing to recalibrate a mismatched scorer"
        )


def _check_two_component_contract(metadata: ModelMetadata, detector: str) -> None:
    version, _ = _expected_contract(detector)
    if metadata.feature_set_version != version:
        raise ValueError(
            f"model {detector} feature_set_version "
            f"{metadata.feature_set_version!r} != current {version!r}; "
            "refusing to recalibrate a mismatched scorer"
        )
    expected = list(detector_features(detector))
    if list(metadata.features) != expected:
        raise ValueError(
            f"model {detector} feature list differs from its full lab "
            "feature vector; refusing to recalibrate a mismatched scorer"
        )


def _load_target_runs(
    run_dirs: Sequence[Path],
) -> list[tuple[GroundTruthRun, Path]]:
    if not run_dirs:
        raise ValueError("recalibrate needs at least one benign run directory")
    expanded: list[Path] = []
    for entry in run_dirs:
        run_dir = Path(entry)
        if run_dir.is_file() and run_dir.name == MANIFEST:
            run_dir = run_dir.parent
        if (run_dir / MANIFEST).is_file():
            expanded.append(run_dir)
            continue
        if run_dir.is_dir():
            from ndr.public import discover_run_dirs

            found = discover_run_dirs(run_dir)
            if not found:
                raise FileNotFoundError(
                    f"{run_dir}: no {MANIFEST} run directory found"
                )
            expanded.extend(found)
            continue
        raise FileNotFoundError(run_dir / MANIFEST)

    runs: list[tuple[GroundTruthRun, Path]] = []
    problems: list[str] = []
    seen: set[str] = set()
    for run_dir in expanded:
        manifest = run_dir / MANIFEST
        run = GroundTruthRun.model_validate_json(
            manifest.read_text(encoding="utf-8")
        )
        if run.run_id in seen:
            raise ValueError(f"duplicate run_id {run.run_id} in target runs")
        seen.add(run.run_id)
        if run.kind != "benign":
            raise ValueError(
                f"{run.run_id}: recalibration needs only benign runs, got "
                f"{run.kind}"
            )
        report = qc_run(run_dir)
        if report["flags"]:
            problems.append(f"{run.run_id}: {', '.join(report['flags'])}")
        runs.append((run, run_dir))
    if problems:
        raise ValueError(
            "target benign runs failed QC; refusing to calibrate on them: "
            + "; ".join(problems)
        )
    return sorted(runs, key=lambda item: item[0].run_id)


def _fit(
    name: str,
    raw: np.ndarray,
    runs: Sequence[GroundTruthRun],
    budget: float,
    components: int = 1,
) -> tuple[BenignCalibrator, float]:
    if raw.size == 0:
        raise InsufficientBenignWindows(name, zero_window_floor(components), 0)
    calibrator = BenignCalibrator.fit(raw, observed_days(runs), name)
    return calibrator, calibrator.threshold(budget, components=components)


def _matrix(snapshots: Sequence, names: Sequence[str]) -> np.ndarray:
    return np.asarray(
        [[snapshot.features[name] for name in names] for snapshot in snapshots],
        dtype=float,
    )


def _write_metadata(
    out_dir: Path,
    metadata: ModelMetadata,
    detector: str,
    runs: Sequence[GroundTruthRun],
    old_model: Path,
    budget: float,
    windows: int,
    *,
    iforest_runs: Sequence[GroundTruthRun] | None = None,
) -> ModelMetadata:
    training = dict(metadata.training)
    training["previous_calibration_source"] = training.get(
        "calibration_source", "public"
    )
    training["previous_calibration_runs"] = list(
        training.get("calibration_runs", [])
    )
    training["calibration_source"] = "target"
    training["calibration_runs"] = [run.run_id for run in runs]
    if iforest_runs is not None:
        training["iforest_runs"] = [run.run_id for run in iforest_runs]
    training["calibration_windows"] = windows
    training["fp_budget_per_day"] = float(budget)
    training["recalibrated_from"] = str(old_model)
    training["recalibrated_at"] = datetime.now(UTC).isoformat()
    allowlist = training.get("allowlist")
    if isinstance(allowlist, dict):
        allowlist = dict(allowlist)
        allowlist["popularity_source"] = "target"
        allowlist.setdefault(
            "popularity_runs", [run.run_id for run in runs]
        )
        training["allowlist"] = allowlist
    updated = ModelMetadata.model_validate(
        metadata.model_copy(
            update={
                "training": training,
                "calibration_source": "target",
                "created_at": datetime.now(UTC),
            }
        ).model_dump()
    )
    if training.get("ml_contract") == ML_ONLY_CONTRACT:
        calibration = dict(updated.calibration)
        calibration.setdefault("m", float(metadata.calibration.get("m", 1.0)))
        updated = updated.model_copy(update={"calibration": calibration})
    (out_dir / "metadata.json").write_text(
        updated.model_dump_json(indent=2), encoding="utf-8"
    )
    return updated


def _recalibrate_d1(
    out_dir: Path, runs: Sequence[tuple[GroundTruthRun, Path]], metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    from ndr.anomaly.train import raw_scores
    from ndr.features.baseline import load_profile
    from ndr.features.conn import build_snapshots
    from ndr.zeek import iter_conn_jsonl

    pipeline = joblib.load(out_dir / "model.joblib")
    profile = load_profile(out_dir / "baseline.json")
    window = int(metadata.training.get("window_seconds", WINDOW_SECONDS))
    snapshots = []
    for _, run_dir in runs:
        snapshots.extend(
            build_snapshots(
                iter_conn_jsonl(run_dir / "conn.jsonl"),
                profile,
                min_events=MIN_EVENTS,
                window_sec=window,
                hop_sec=WINDOW_HOP_SECONDS,
            )
        )
    raw = raw_scores(pipeline, snapshots)
    calibrator, threshold = _fit(
        "D1", raw, [run for run, _ in runs], budget
    )
    calibrator.save(out_dir / "calibration.npz")
    metadata = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": calibrator.summary(budget),
        }
    )
    return metadata, len(snapshots)


def _recalibrate_d2(
    out_dir: Path, runs: Sequence[tuple[GroundTruthRun, Path]], metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    from ndr.features.baseline import (
        build_raw_profile,
        finalize_profile,
        save_profile,
    )
    from ndr.features.heuristics import raw_score, scan_contributions
    from ndr.features.scan import (
        SCAN_FEATURE_SET_VERSION,
        build_scan_snapshots,
    )
    from ndr.zeek import iter_conn_jsonl

    conn_paths = [run_dir / "conn.jsonl" for _, run_dir in runs]
    # TRW's theta0 and the known-destination novelty set are environment
    # parameters, but fitting them on the same windows that calibrate the
    # threshold would zero every novelty/TRW term (every destination known,
    # every first contact seeded).  Mirror train_scan: build the profile from
    # an earlier slice and calibrate on the held-out rest.
    if len(runs) < 2:
        raise ValueError(
            "recalibrate D2 needs >= 2 target benign runs: one slice builds "
            "the first-contact/rarity profile, the other is held out for "
            "calibration"
        )
    split_at = max(1, len(runs) // 3)
    profile_paths = conn_paths[:split_at]
    calibration_paths = conn_paths[split_at:]
    profile = build_raw_profile(
        record for path in profile_paths for record in iter_conn_jsonl(path)
    )
    profile.feature_set_version = SCAN_FEATURE_SET_VERSION
    window = int(metadata.training.get("window_seconds", 300))
    min_events = int(metadata.training.get("min_events", 10))
    profile_snapshots = []
    for path in profile_paths:
        profile_snapshots.extend(
            build_scan_snapshots(
                iter_conn_jsonl(path),
                profile,
                min_events=min_events,
                window_sec=window,
                layer0=Layer0Index.from_run_dir(path.parent),
            )
        )
    if not profile_snapshots:
        raise InsufficientBenignWindows("D2", zero_window_floor(), 0)
    profile = finalize_profile(profile, profile_snapshots)
    snapshots = []
    for path in calibration_paths:
        snapshots.extend(
            build_scan_snapshots(
                iter_conn_jsonl(path),
                profile,
                min_events=min_events,
                window_sec=window,
                layer0=Layer0Index.from_run_dir(path.parent),
            )
        )
    if not snapshots:
        raise InsufficientBenignWindows("D2", zero_window_floor(), 0)
    save_profile(profile, out_dir / "baseline.json")

    raw = np.asarray(
        [raw_score(scan_contributions(snapshot.features)) for snapshot in snapshots],
        dtype=float,
    )
    calibrator, threshold = _fit(
        "D2", raw, [run for run, _ in runs[split_at:]], budget
    )
    calibrator.save(out_dir / "calibration.npz")
    training = dict(metadata.training)
    training["theta0"] = float(profile.first_contact_success())
    training["known_destinations"] = len(profile.dst_host_counts)
    training["profile_runs"] = [run.run_id for run, _ in runs[:split_at]]
    training["calibration_slice_runs"] = [
        run.run_id for run, _ in runs[split_at:]
    ]
    metadata = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": calibrator.summary(budget),
            "training": training,
        }
    )
    return metadata, len(snapshots)


def _recalibrate_d3(
    out_dir: Path, runs: Sequence[tuple[GroundTruthRun, Path]], metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    from ndr.features.brute import (
        build_brute_snapshots,
        load_auth_records,
        load_brute_profile,
    )
    from ndr.features.heuristics import brute_contributions, raw_score

    profile = load_brute_profile(out_dir / "baseline.json")
    window = int(metadata.training.get("window_seconds", 300))
    min_events = int(metadata.training.get("min_events", 5))
    snapshots = []
    for _, run_dir in runs:
        snapshots.extend(
            build_brute_snapshots(
                load_auth_records(run_dir),
                profile,
                min_events=min_events,
                window_sec=window,
                layer0=Layer0Index.from_run_dir(run_dir),
            )
        )
    raw = np.asarray(
        [raw_score(brute_contributions(snapshot.features)) for snapshot in snapshots],
        dtype=float,
    )
    calibrator, threshold = _fit("D3", raw, [run for run, _ in runs], budget)
    calibrator.save(out_dir / "calibration.npz")
    metadata = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": calibrator.summary(budget),
        }
    )
    return metadata, len(snapshots)


def _recalibrate_d4(
    out_dir: Path, runs: Sequence[tuple[GroundTruthRun, Path]], metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    from ndr.features.heuristics import malware_contributions, raw_score
    from ndr.features.malware import (
        build_download_snapshots,
        load_download_profile,
    )

    profile = load_download_profile(out_dir / "download_baseline.json")
    snapshots = []
    for _, run_dir in runs:
        snapshots.extend(build_download_snapshots(run_dir, profile))
    raw = np.asarray(
        [
            raw_score(malware_contributions(snapshot.features))
            for snapshot in snapshots
        ],
        dtype=float,
    )
    calibrator, threshold = _fit("D4", raw, [run for run, _ in runs], budget)
    calibrator.save(out_dir / "calibration.npz")
    metadata = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": calibrator.summary(budget),
        }
    )
    return metadata, len(snapshots)


def _recalibrate_d5(
    out_dir: Path, runs: Sequence[tuple[GroundTruthRun, Path]], metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    from ndr.beacon.train import (
        BEACON_SCORER_SCORECARD,
        COMPONENTS,
        LEVEL_ORDER,
        heuristic_raw_scores,
        iforest_matrix,
        novelty_raw_scores,
    )
    from ndr.features.baseline import (
        build_raw_profile,
        load_profile,
        save_profile,
    )
    from ndr.features.beacon import build_beacon_snapshots
    from ndr.features.heuristics import beacon_guard
    from ndr.zeek import iter_conn_jsonl

    scorecard = metadata.scorer == BEACON_SCORER_SCORECARD
    components = COMPONENTS if scorecard else 1
    profile = load_profile(out_dir / "baseline.json")
    # The destination-popularity allowlist must follow the deployment
    # environment: rebuild it from the target benign runs instead of keeping
    # the public training baseline's addresses. Rarity/novelty stay on the
    # public profile (only the calibrator is refit).
    popularity = build_raw_profile(
        record
        for _, run_dir in runs
        for record in iter_conn_jsonl(run_dir / "conn.jsonl")
    )
    save_profile(popularity, out_dir / "popularity.json")
    iforest = (
        joblib.load(out_dir / "iforest.joblib") if scorecard else None
    )
    records = [run for run, _ in runs]
    layer0_by_run = {
        run_dir: Layer0Index.from_run_dir(run_dir) for _, run_dir in runs
    }
    levels_info = metadata.training.get("levels", {})
    levels: dict[str, dict] = {}
    calibration: dict[str, float] = {}
    windows = 0
    for level in LEVEL_ORDER:
        info = levels_info.get(level)
        if info is None:
            raise ValueError(f"model metadata is missing D5 level {level!r}")
        window_sec = int(info["window_seconds"])
        hop_sec = int(info["hop_seconds"])
        min_events = int(info.get("min_events", 8))
        snapshots = []
        for _, run_dir in runs:
            snapshots.extend(
                build_beacon_snapshots(
                    list(iter_conn_jsonl(run_dir / "conn.jsonl")),
                    profile,
                    min_events=min_events,
                    window_sec=window_sec,
                    hop_sec=hop_sec,
                    level=level,
                    popularity_baseline=popularity,
                    layer0=layer0_by_run[run_dir],
                )
            )
        if not snapshots:
            raise InsufficientBenignWindows(
                f"D5-{level}", zero_window_floor(components), 0
            )
        eligible = [
            snapshot
            for snapshot in snapshots
            if beacon_guard(snapshot.features)
        ]
        if not eligible:
            raise InsufficientBenignWindows(
                f"D5-{level}", zero_window_floor(components), 0
            )
        windows += len(snapshots)
        calibrator_heuristic, threshold = _fit(
            f"D5-{level}-heuristic",
            heuristic_raw_scores(eligible),
            records,
            budget,
            components=components,
        )
        calibrator_heuristic.save(
            out_dir / f"calibration_{level}_heuristic.npz"
        )
        levels[level] = {
            "window_seconds": window_sec,
            "hop_seconds": hop_sec,
            "min_events": min_events,
            "threshold": float(threshold),
            "fp_budget_per_day": float(budget),
            "calibration_windows": len(snapshots),
            "guard_windows": len(eligible),
            "components": components,
            "heuristic": calibrator_heuristic.summary(budget),
        }
        calibration[f"{level}_threshold"] = float(threshold)
        calibration[f"{level}_window_seconds"] = float(window_sec)
        calibration[f"{level}_hop_seconds"] = float(hop_sec)
        calibration[f"{level}_guard_windows"] = float(len(eligible))
        for key, value in calibrator_heuristic.summary(budget).items():
            calibration[f"{level}_heuristic_{key}"] = value
        if iforest is not None:
            matrix = iforest_matrix(eligible)
            calibrator_iforest, _ = _fit(
                f"D5-{level}-iforest",
                anomaly_raw(iforest, matrix),
                records,
                budget,
                components=components,
            )
            calibrator_novelty, _ = _fit(
                f"D5-{level}-novelty",
                novelty_raw_scores(eligible),
                records,
                budget,
                components=components,
            )
            calibrator_iforest.save(
                out_dir / f"calibration_{level}_iforest.npz"
            )
            calibrator_novelty.save(
                out_dir / f"calibration_{level}_novelty.npz"
            )
            levels[level]["iforest"] = calibrator_iforest.summary(budget)
            levels[level]["novelty"] = calibrator_novelty.summary(budget)
            for key, value in calibrator_iforest.summary(budget).items():
                calibration[f"{level}_iforest_{key}"] = value
            for key, value in calibrator_novelty.summary(budget).items():
                calibration[f"{level}_novelty_{key}"] = value

    training = dict(metadata.training)
    training["levels"] = levels
    metadata = metadata.model_copy(
        update={
            "threshold": float(levels[LEVEL_ORDER[-1]]["threshold"]),
            "calibration": calibration,
            "training": training,
        }
    )
    return metadata, windows


def _recalibrate_d6(
    out_dir: Path, runs: Sequence[tuple[GroundTruthRun, Path]], metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    from ndr.features.heuristics import lateral_contributions, raw_score
    from ndr.features.lateral import (
        build_lateral_snapshots,
        load_lateral_events,
        load_lateral_profile,
    )

    profile = load_lateral_profile(out_dir / "lateral_baseline.json")
    min_events = int(metadata.training.get("min_events", 3))
    snapshots = []
    for _, run_dir in runs:
        snapshots.extend(
            build_lateral_snapshots(
                load_lateral_events(run_dir),
                profile,
                min_events=min_events,
                layer0=Layer0Index.from_run_dir(run_dir),
            )
        )
    raw = np.asarray(
        [
            raw_score(lateral_contributions(snapshot.features))
            for snapshot in snapshots
        ],
        dtype=float,
    )
    calibrator, threshold = _fit("D6", raw, [run for run, _ in runs], budget)
    calibrator.save(out_dir / "calibration.npz")
    metadata = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": calibrator.summary(budget),
        }
    )
    return metadata, len(snapshots)


def _recalibrate_d7(
    out_dir: Path, runs: Sequence[tuple[GroundTruthRun, Path]], metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    from ndr.dns.train import COMPONENTS, heuristic_raw_scores
    from ndr.features.dns import DNS_LGBM_FEATURES, build_dns_snapshots
    from ndr.features.dns_baseline import load_dns_profile
    from ndr.features.heuristics import dns_guard
    from ndr.features.lgbm import raw_scores
    from ndr.zeek import iter_dns_jsonl

    profile = load_dns_profile(out_dir / "dns_baseline.json")
    heuristic_only = metadata.scorer == "heuristic"
    lgbm = None if heuristic_only else joblib.load(out_dir / "lgbm.joblib")
    min_events = int(metadata.training.get("min_events", 10))
    resolvers = tuple(
        str(host) for host in (metadata.training.get("resolvers") or ())
    )
    snapshots = []
    for _, run_dir in runs:
        snapshots.extend(
            build_dns_snapshots(
                list(iter_dns_jsonl(run_dir / "dns.jsonl")),
                profile,
                min_events=min_events,
                resolvers=resolvers,
                layer0=Layer0Index.from_run_dir(run_dir),
            )
        )
    records = [run for run, _ in runs]
    guard_snapshots = [
        snapshot
        for snapshot in snapshots
        if dns_guard(snapshot.features, min_unique=min_events)
    ]
    if not guard_snapshots:
        raise InsufficientBenignWindows(
            "D7", zero_window_floor(COMPONENTS if not heuristic_only else 1), 0
        )
    if heuristic_only:
        calibrator_heuristic, threshold = _fit(
            "D7-heuristic",
            heuristic_raw_scores(guard_snapshots),
            records,
            budget,
        )
        calibrator_heuristic.save(out_dir / "calibration_heuristic.npz")
        calibration = {
            f"heuristic_{key}": float(value)
            for key, value in calibrator_heuristic.summary(budget).items()
        }
        calibration["threshold"] = float(threshold)
        calibration["guard_windows"] = float(len(guard_snapshots))
    else:
        calibrator_lgbm, threshold = _fit(
            "D7-lgbm",
            raw_scores(lgbm, _matrix(guard_snapshots, DNS_LGBM_FEATURES)),
            records,
            budget,
            components=COMPONENTS,
        )
        calibrator_heuristic, _ = _fit(
            "D7-heuristic",
            heuristic_raw_scores(guard_snapshots),
            records,
            budget,
            components=COMPONENTS,
        )
        calibrator_lgbm.save(out_dir / "calibration_lgbm.npz")
        calibrator_heuristic.save(out_dir / "calibration_heuristic.npz")
        calibration = {
            f"lgbm_{key}": float(value)
            for key, value in calibrator_lgbm.summary(budget).items()
        }
        calibration.update(
            {
                f"heuristic_{key}": float(value)
                for key, value in calibrator_heuristic.summary(budget).items()
            }
        )
        calibration["threshold"] = float(threshold)
        calibration["guard_windows"] = float(len(guard_snapshots))
    training = dict(metadata.training)
    training["calibration_windows"] = len(snapshots)
    training["calibration_guard_windows"] = len(guard_snapshots)
    metadata = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": calibration,
            "training": training,
        }
    )
    return metadata, len(snapshots)


def _recalibrate_two_component(
    out_dir: Path,
    runs: Sequence[tuple[GroundTruthRun, Path]],
    metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    """Refit each target Isolation Forest and both conformal calibrators.

    Spec §5.3 splits the target benign runs: the first third (sorted by
    ``run_id``) refits the Isolation Forest, the remainder calibrates the
    supervised and forest components on disjoint traffic. Fewer than two
    target runs cannot provide both sides and is refused. D5 keeps one pair
    per window level; the target destination-popularity allowlist is rebuilt
    from the same benign runs before any snapshot is built (R33).
    """

    if len(runs) < 2:
        raise ValueError(
            "two-component recalibration needs >= 2 target benign runs: "
            "the first third refits the Isolation Forest and the rest "
            "calibrates the p-values"
        )
    detector = _detector(metadata)
    features = list(detector_features(detector))
    split_at = max(1, len(runs) // 3)
    iforest_runs = list(runs[:split_at])
    calibration_runs = list(runs[split_at:])

    popularity = None
    if detector == "D5":
        from ndr.features.baseline import build_raw_profile, save_profile
        from ndr.zeek import iter_conn_jsonl

        popularity = build_raw_profile(
            record
            for _, run_dir in runs
            for record in iter_conn_jsonl(run_dir / "conn.jsonl")
        )
        save_profile(popularity, out_dir / "popularity.json")

    guard = calibration_guard(
        detector, min_events=metadata.training.get("min_events")
    )
    levels = component_levels(detector)
    calibration_levels: dict[str, dict] = {}
    thresholds: dict[str, float] = {}
    total_windows = 0
    total_iforest_windows = 0

    for level in levels or (None,):
        forest_snapshots: list = []
        for _, run_dir in iforest_runs:
            forest_snapshots.extend(
                snapshots_for_run(
                    detector,
                    out_dir,
                    run_dir,
                    metadata,
                    level=level,
                    popularity_baseline=popularity,
                )
            )
        if not forest_snapshots:
            raise InsufficientBenignWindows(
                detector, zero_window_floor(COMPONENTS), 0
            )

        calibration_snapshots: list = []
        for _, run_dir in calibration_runs:
            calibration_snapshots.extend(
                snapshots_for_run(
                    detector,
                    out_dir,
                    run_dir,
                    metadata,
                    level=level,
                    popularity_baseline=popularity,
                )
            )
        eligible = (
            calibration_snapshots
            if guard is None
            else [
                snapshot
                for snapshot in calibration_snapshots
                if guard(snapshot.features)
            ]
        )
        if not eligible:
            raise InsufficientBenignWindows(
                detector,
                zero_window_floor(COMPONENTS),
                len(calibration_snapshots),
            )

        iforest = fit_iforest(feature_matrix(forest_snapshots, features))
        joblib.dump(iforest, out_dir / iforest_filename(level))
        supervised = joblib.load(out_dir / supervised_filename(level))

        matrix = feature_matrix(eligible, features)
        run_records = [run for run, _ in calibration_runs]
        calibrator_supervised, threshold = calibrate_benign(
            supervised_raw_scores(supervised, matrix),
            run_records,
            f"{detector}{_level_label(level)}-{SUPERVISED_MODEL_NAME}",
            budget,
            components=COMPONENTS,
        )
        calibrator_iforest, _ = calibrate_benign(
            iforest_raw_scores(iforest, matrix),
            run_records,
            f"{detector}{_level_label(level)}-{IFOREST_MODEL_NAME}",
            budget,
            components=COMPONENTS,
        )
        calibrator_supervised.save(
            out_dir / calibration_supervised_filename(level)
        )
        calibrator_iforest.save(
            out_dir / calibration_iforest_filename(level)
        )

        thresholds[str(level)] = float(threshold)
        level_calibration = {
            "alpha": float(
                calibrator_supervised.summary(budget)["alpha"]
            ),
            "benign_windows": float(len(calibration_snapshots)),
        }
        if guard is not None:
            level_calibration["guard_eligible_windows"] = float(len(eligible))
        calibration_levels[str(level)] = level_calibration
        total_windows += len(eligible)
        total_iforest_windows += len(forest_snapshots)

    if levels:
        calibration = {"m": float(COMPONENTS), "levels": calibration_levels}
        threshold = thresholds[levels[-1]]
    else:
        calibration = {"m": float(COMPONENTS), **calibration_levels["None"]}
        threshold = thresholds["None"]

    training = dict(metadata.training)
    training["iforest_runs"] = [run.run_id for run, _ in iforest_runs]
    training["iforest_windows"] = total_iforest_windows
    training["calibration_windows"] = total_windows
    if guard is not None:
        training["calibration_guard_windows"] = total_windows
    if popularity is not None:
        allowlist = training.get("allowlist")
        if isinstance(allowlist, dict):
            allowlist = dict(allowlist)
            allowlist["popularity_source"] = "target"
            allowlist["popularity_runs"] = [
                run.run_id for run, _ in runs
            ]
            training["allowlist"] = allowlist
    updated = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": calibration,
            "training": training,
        }
    )
    return updated, total_windows


def _level_label(level: str | None) -> str:
    return "" if level is None else f"-{level}"


def _drop_legacy_calibrators(out_dir: Path) -> None:
    """Remove lab-era single-component calibrators after target recalibration.

    R32: a target-labelled model must not keep a lab threshold that a legacy
    scorer could still load. Per-level ``*_heuristic``/``*_novelty`` files are
    legacy D5 artifacts; the two-component ``*_supervised``/``*_iforest`` ones
    are kept.
    """

    names = ["calibration.npz", "calibration_heuristic.npz", "calibration_lgbm.npz"]
    for level in component_levels("D5"):
        names.extend(
            [
                f"calibration_{level}_heuristic.npz",
                f"calibration_{level}_novelty.npz",
            ]
        )
    for name in names:
        (out_dir / name).unlink(missing_ok=True)


def _recalibrate_ml_only(
    out_dir: Path,
    runs: Sequence[tuple[GroundTruthRun, Path]],
    metadata: ModelMetadata,
    budget: float,
) -> tuple[ModelMetadata, int]:
    """Recalibrate a ``zeek-ml-v1`` detector on disjoint target benign slices.

    The first third fits the target Isolation Forest; the remaining runs
    calibrate the conformal p-values. m=2 keeps the supervised component
    unchanged and recalibrates both calibrators; an m=1 fallback package is
    handled separately as its own calibrated scorer (only the Isolation
    Forest is written and calibrated). No event or calibration guard is used.
    """

    if len(runs) < 2:
        raise ValueError(
            "two-component recalibration needs >= 2 target benign runs: "
            "the first third refits the Isolation Forest and the rest "
            "calibrates the p-values"
        )
    detector = _detector(metadata)
    if detector not in ("D2", "D3", "D5", "D6", "D7"):
        raise ValueError(f"{detector}: not a two-component detector")
    features = list(ml_only_features(detector))
    calibration = metadata.calibration
    raw_m = calibration.get("m")
    if raw_m not in (1, 1.0, 2, 2.0) or isinstance(raw_m, bool):
        raise ValueError(f"{detector}: invalid ML-only calibration m={raw_m!r}")
    m = int(raw_m)
    iforest_only = m == 1
    if metadata.scorer not in (
        (IFOREST_SCORER, TWO_COMPONENT_SCORER)
        if iforest_only
        else (TWO_COMPONENT_SCORER,)
    ):
        raise ValueError(
            f"{detector}: scorer {metadata.scorer!r} does not match m={m}"
        )
    components = 1 if iforest_only else COMPONENTS
    split_at = max(1, len(runs) // 3)
    iforest_runs = list(runs[:split_at])
    calibration_runs = list(runs[split_at:])
    if not calibration_runs:
        raise ValueError(
            "target benign runs must split into a fit and calibration slice"
        )

    popularity = None
    if detector == "D5":
        from ndr.features.baseline import build_raw_profile, save_profile
        from ndr.zeek import iter_conn_jsonl

        popularity = build_raw_profile(
            record
            for _, run_dir in iforest_runs
            for record in iter_conn_jsonl(run_dir / "conn.jsonl")
        )
        popularity.feature_set_version = ML_ONLY_CONTRACT
        save_profile(popularity, out_dir / "popularity.json")

    levels = component_levels(detector)
    calibration_levels: dict[str, dict] = {}
    thresholds: dict[str, float] = {}
    total_windows = 0
    total_iforest_windows = 0
    for level in levels or (None,):
        forest_snapshots = []
        for _, run_dir in iforest_runs:
            forest_snapshots.extend(
                snapshots_for_run(
                    detector,
                    out_dir,
                    run_dir,
                    metadata,
                    level=level,
                    popularity_baseline=popularity,
                )
            )
        if not forest_snapshots:
            raise InsufficientBenignWindows(
                detector, zero_window_floor(components), 0
            )
        calibration_snapshots = []
        for _, run_dir in calibration_runs:
            calibration_snapshots.extend(
                snapshots_for_run(
                    detector,
                    out_dir,
                    run_dir,
                    metadata,
                    level=level,
                    popularity_baseline=popularity,
                )
            )
        if not calibration_snapshots:
            raise InsufficientBenignWindows(
                detector,
                zero_window_floor(components),
                len(calibration_snapshots),
            )
        iforest = fit_iforest(feature_matrix(forest_snapshots, features))
        joblib.dump(iforest, out_dir / iforest_filename(level))
        matrix = feature_matrix(calibration_snapshots, features)
        run_records = [run for run, _ in calibration_runs]
        if iforest_only:
            calibrator_iforest, threshold = calibrate_benign(
                iforest_raw_scores(iforest, matrix),
                run_records,
                f"{detector}{_level_label(level)}-{IFOREST_MODEL_NAME}",
                budget,
                components=1,
            )
            calibrator_iforest.save(
                out_dir / calibration_iforest_filename(level)
            )
            (out_dir / supervised_filename(level)).unlink(missing_ok=True)
            (
                out_dir / calibration_supervised_filename(level)
            ).unlink(missing_ok=True)
            primary = calibrator_iforest
        else:
            supervised = joblib.load(out_dir / supervised_filename(level))
            calibrator_supervised, threshold = calibrate_benign(
                supervised_raw_scores(supervised, matrix),
                run_records,
                f"{detector}{_level_label(level)}-{SUPERVISED_MODEL_NAME}",
                budget,
                components=COMPONENTS,
            )
            calibrator_iforest, _ = calibrate_benign(
                iforest_raw_scores(iforest, matrix),
                run_records,
                f"{detector}{_level_label(level)}-{IFOREST_MODEL_NAME}",
                budget,
                components=COMPONENTS,
            )
            calibrator_supervised.save(
                out_dir / calibration_supervised_filename(level)
            )
            calibrator_iforest.save(
                out_dir / calibration_iforest_filename(level)
            )
            primary = calibrator_supervised
        thresholds[str(level)] = float(threshold)
        calibration_levels[str(level)] = {
            "alpha": float(primary.summary(budget)["alpha"]),
            "benign_windows": float(len(calibration_snapshots)),
            "components": components,
        }
        total_windows += len(calibration_snapshots)
        total_iforest_windows += len(forest_snapshots)

    if levels:
        updated_calibration: dict = {
            "m": float(components),
            "levels": calibration_levels,
        }
        threshold = thresholds[levels[-1]]
    else:
        updated_calibration = {
            "m": float(components),
            **calibration_levels["None"],
        }
        threshold = thresholds["None"]

    training = dict(metadata.training)
    training.update(
        {
            "iforest_runs": [run.run_id for run, _ in iforest_runs],
            "iforest_windows": total_iforest_windows,
            "calibration_windows": total_windows,
            "fp_budget_per_day": float(budget),
            "components": components,
            "iforest_only": bool(iforest_only),
            "calibration_source": "target",
            "ml_contract": ML_ONLY_CONTRACT,
        }
    )
    if popularity is not None:
        training["popularity_runs"] = [
            run.run_id for run, _ in iforest_runs
        ]
    updated = metadata.model_copy(
        update={
            "threshold": float(threshold),
            "calibration": updated_calibration,
            "training": training,
        }
    )
    return updated, total_windows


_REFIT = {
    "D1": _recalibrate_d1,
    "D2": _recalibrate_d2,
    "D3": _recalibrate_d3,
    "D4": _recalibrate_d4,
    "D5": _recalibrate_d5,
    "D6": _recalibrate_d6,
    "D7": _recalibrate_d7,
}


def recalibrate_model(
    model_dir: Path,
    run_dirs: Sequence[Path],
    out_dir: Path,
    fp_budget_per_day: float | None = None,
) -> ModelMetadata:
    """Copy ``model_dir`` to ``out_dir`` and refit its calibrators on target benign."""

    model = Path(model_dir).resolve()
    out = Path(out_dir).resolve()
    metadata_path = model / "metadata.json"
    if not metadata_path.is_file():
        raise FileNotFoundError(metadata_path)
    metadata = ModelMetadata.model_validate_json(
        metadata_path.read_text(encoding="utf-8")
    )
    detector = _detector(metadata)
    ml_only = metadata.training.get("ml_contract") == ML_ONLY_CONTRACT
    if ml_only:
        validate_ml_only(model, metadata)
        two_component = detector != "D1"
    else:
        two_component = has_two_component(model)
        if two_component:
            _check_two_component_contract(metadata, detector)
        else:
            _check_contract(metadata, detector)

    runs = _load_target_runs(run_dirs)
    budget = float(
        fp_budget_per_day
        if fp_budget_per_day is not None
        else metadata.training.get("fp_budget_per_day", 1.0)
    )
    if not np.isfinite(budget) or budget <= 0.0:
        raise ValueError(f"fp_budget_per_day must be > 0, got {budget}")

    if out == model or model in out.parents:
        raise ValueError(f"{out}: refusing to recalibrate into the model directory")
    if out.exists():
        if not out.is_dir():
            raise ValueError(f"{out}: output must be a directory")
        if next(out.iterdir(), None) is not None:
            raise ValueError(f"{out}: output directory must be empty")
        out.rmdir()

    shutil.copytree(model, out)
    try:
        if two_component:
            if ml_only:
                updated, windows = _recalibrate_ml_only(
                    out, runs, metadata, budget
                )
            else:
                updated, windows = _recalibrate_two_component(
                    out, runs, metadata, budget
                )
            split_at = max(1, len(runs) // 3)
            written = _write_metadata(
                out,
                updated,
                detector,
                [run for run, _ in runs[split_at:]],
                model,
                budget,
                windows,
                iforest_runs=[run for run, _ in runs[:split_at]],
            )
            _drop_legacy_calibrators(out)
            return written
        updated, windows = _REFIT[detector](
            out, runs, metadata, budget
        )
        return _write_metadata(
            out,
            updated,
            detector,
            [run for run, _ in runs],
            model,
            budget,
            windows,
        )
    except Exception:
        shutil.rmtree(out, ignore_errors=True)
        raise
