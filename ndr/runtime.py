"""Inference-only runtime for prepared or live Zeek windows."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path

from ndr.anomaly.score import score
from ndr.anomaly.train import discover_runs
from ndr.beacon.score import score_beacon
from ndr.brute.score import score_brute
from ndr.contracts import DetectionEvent, GroundTruthRun, ModelMetadata
from ndr.dns.score import score_dns
from ndr.elk import ElkConfig, export_alerts
from ndr.lab import LAB_RUN_FILENAMES, prepare_lab_runs
from ndr.lateral.score import score_lateral
from ndr.malware.score import score_malware
from ndr.risk.engine import (
    build_alerts,
    load_detections,
    load_enrichment,
    write_alerts,
)
from ndr.scan.score import score_scan

MODEL_KEYS = (
    "anomaly",
    "scan",
    "brute",
    "malware",
    "beacon",
    "lateral",
    "dns",
)
ALIGNMENT_SECONDS = 600
# Batch inference must rebuild the 6 h long-window horizon (spec: state
# horizon 6 h), plus the emission slice: the first 3600 s window ending inside
# the slice starts one window before it and its long-window features must see
# all six hours of history.
LOOKBACK_SECONDS = 21600 + ALIGNMENT_SECONDS
DETECTOR_KEYS = ("D1", "D2", "D3", "D4", "D5", "D6", "D7")
DETECTOR_FILES = {
    "D1": "anomaly.jsonl",
    "D2": "scan.jsonl",
    "D3": "brute.jsonl",
    "D4": "malware.jsonl",
    "D5": "beacon.jsonl",
    "D6": "lateral.jsonl",
    "D7": "dns.jsonl",
}
DETECTOR_MODELS = {
    detector: model
    for detector, model in zip(DETECTOR_KEYS, MODEL_KEYS)
}
DETECTOR_SCORERS = {
    "D1": score,
    "D2": score_scan,
    "D3": score_brute,
    "D4": score_malware,
    "D5": score_beacon,
    "D6": score_lateral,
    "D7": score_dns,
}


def model_dirs_from_root(root: Path) -> dict[str, Path]:
    """Model dirs present under ``root``, keyed like :data:`MODEL_KEYS`.

    Lab training only writes the detectors it could calibrate, so a deploy
    root may hold a subset. At least one detector must be present.
    """

    root = Path(root)
    dirs = {key: root / key for key in MODEL_KEYS if (root / key).is_dir()}
    if not dirs:
        raise FileNotFoundError(f"{root}: no detector model directories")
    return dirs


def _score_ml_only_d1(
    input_dir: Path, model_dir: Path, metadata: ModelMetadata
) -> list[DetectionEvent]:
    import joblib

    from ndr.anomaly.score import score_snapshots as score_d1_snapshots
    from ndr.features.baseline import load_profile
    from ndr.features.calibration import BenignCalibrator
    from ndr.features.conn import build_snapshots
    from ndr.zeek import iter_conn_jsonl

    profile = load_profile(model_dir / "baseline.json")
    pipeline = joblib.load(model_dir / "model.joblib")
    calibrator = BenignCalibrator.load(model_dir / "calibration.npz")
    events: list[DetectionEvent] = []
    for _, conn_path in discover_runs(input_dir):
        snapshots = build_snapshots(
            iter_conn_jsonl(conn_path), profile, min_events=1
        )
        events.extend(
            score_d1_snapshots(
                snapshots, pipeline, metadata, profile, calibrator
            )
        )
    return events


def score_snapshots(
    detector: str,
    input_dir: Path,
    model_dir: Path,
    out_path: Path,
) -> list[DetectionEvent]:
    """Score one detector's runs, dispatching on the model layout (R32).

    Two-component dirs are scored through :mod:`ndr.two_component` (both D5
    levels); legacy dirs through the detector's ``score_*`` function. A dir
    whose metadata claims the two-component scorer without the component
    artifacts is refused instead of falling back to a stale lab threshold.
    ``zeek-ml-v1`` bundles are validated through
    :func:`ndr.two_component.validate_ml_only` and never touch rule logs.
    """

    from ndr.two_component import (
        ML_ONLY_CONTRACT,
        TWO_COMPONENT_SCORER,
        detector_from_metadata,
        has_two_component,
        score_two_component,
        snapshots_for_run,
        validate_ml_only,
    )

    input_dir = Path(input_dir)
    model_dir = Path(model_dir)
    metadata = ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )
    contract = metadata.training.get("ml_contract")
    if contract is not None and contract != ML_ONLY_CONTRACT:
        raise ValueError(
            f"{model_dir}: unknown ml_contract {contract!r}; expected "
            f"{ML_ONLY_CONTRACT!r}"
        )
    if contract == ML_ONLY_CONTRACT:
        validate_ml_only(model_dir, metadata)
        if detector_from_metadata(metadata) != detector:
            raise ValueError(
                f"{model_dir}: model {metadata.model_name!r} is not {detector}"
            )
        if detector == "D1":
            events = _score_ml_only_d1(input_dir, model_dir, metadata)
        else:
            runs = discover_runs(input_dir, LAB_RUN_FILENAMES[detector])
            events = []
            if detector == "D5":
                levels = metadata.calibration.get("levels", {})
                if not isinstance(levels, dict) or not levels:
                    raise ValueError(
                        f"{model_dir}: D5 metadata has no level calibrators"
                    )
                for level in levels:
                    snapshots = []
                    for _, path in runs:
                        snapshots.extend(
                            snapshots_for_run(
                                detector,
                                model_dir,
                                path.parent,
                                metadata,
                                level=level,
                            )
                        )
                    events.extend(
                        score_two_component(
                            model_dir, snapshots, level=level
                        )
                    )
            else:
                snapshots = []
                for _, path in runs:
                    snapshots.extend(
                        snapshots_for_run(
                            detector, model_dir, path.parent, metadata
                        )
                    )
                events = score_two_component(model_dir, snapshots)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8") as handle:
            for event in events:
                handle.write(event.model_dump_json() + "\n")
        return events

    if not has_two_component(model_dir):
        if metadata.scorer == TWO_COMPONENT_SCORER:
            raise ValueError(
                f"{model_dir}: scorer {TWO_COMPONENT_SCORER!r} but no "
                "component artifacts; refusing to score a partial model"
            )
        return DETECTOR_SCORERS[detector](
            input_dir=input_dir,
            model_dir=model_dir,
            out_path=out_path,
        )
    if metadata.scorer != TWO_COMPONENT_SCORER:
        raise ValueError(
            f"{model_dir}: two-component artifacts with scorer "
            f"{metadata.scorer!r}"
        )
    if detector_from_metadata(metadata) != detector:
        raise ValueError(
            f"{model_dir}: model {metadata.model_name!r} is not {detector}"
        )
    runs = discover_runs(input_dir, LAB_RUN_FILENAMES[detector])
    events: list[DetectionEvent] = []
    if detector == "D5":
        levels = metadata.calibration.get("levels", {})
        if not isinstance(levels, dict) or not levels:
            raise ValueError(f"{model_dir}: D5 metadata has no level calibrators")
        for level in levels:
            snapshots = []
            for _, path in runs:
                snapshots.extend(
                    snapshots_for_run(
                        detector, model_dir, path.parent, metadata, level=level
                    )
                )
            events.extend(
                score_two_component(model_dir, snapshots, level=level)
            )
    else:
        snapshots = []
        for _, path in runs:
            snapshots.extend(
                snapshots_for_run(detector, model_dir, path.parent, metadata)
            )
        events = score_two_component(model_dir, snapshots)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(event.model_dump_json() + "\n")
    return events


def _write_detections(path: Path, events: Sequence[DetectionEvent]) -> None:
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(event.model_dump_json() + "\n")


def _validate_window(start: datetime, end: datetime) -> None:
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("window timestamps must be timezone-aware")
    if start >= end:
        raise ValueError("window start must be before end")
    if int(start.timestamp()) % ALIGNMENT_SECONDS != 0:
        raise ValueError("window start must be aligned to 600 seconds")
    if int(end.timestamp()) % ALIGNMENT_SECONDS != 0:
        raise ValueError("window end must be aligned to 600 seconds")


def prepare_live_run(
    raw_roots: Sequence[Path],
    out_dir: Path,
    start: datetime,
    end: datetime,
) -> Path:
    _validate_window(start, end)
    start = start.astimezone(UTC)
    end = end.astimezone(UTC)
    run_id = f"live-{int(start.timestamp())}"
    run = GroundTruthRun(
        run_id=run_id,
        scenario="live",
        kind="benign",
        variant="live",
        start_ts=start,
        end_ts=end,
        attacker_ip="0.0.0.0",
        victim_ip="0.0.0.0",
        tool="live",
        mitre_tactic=[],
        mitre_technique=[],
        expected_detection=[],
        notes="live batch",
    )
    prepare_lab_runs(
        raw_roots,
        [run],
        Path(out_dir),
        require_events=False,
    )
    return Path(out_dir) / run_id


def _guard_outputs(workdir: Path, detections_dir: Path) -> None:
    for path in (
        detections_dir,
        workdir / "alerts.jsonl",
        workdir / "summary.json",
    ):
        if path.exists():
            raise ValueError(f"{path}: already exists")


def run_infer(
    runs_dir: Path,
    workdir: Path,
    model_dirs: Mapping[str, Path],
    enrichment_path: Path | None = None,
    export_elk: bool = False,
    emit_start: datetime | None = None,
    emit_end: datetime | None = None,
) -> dict:
    """Score prepared run directories with the available detector models.

    ``model_dirs`` may name a subset of :data:`MODEL_KEYS` (lab training skips
    detectors it cannot calibrate); detectors without a model dir are listed
    in ``summary["missing_detectors"]`` and produce no detection file. When
    ``emit_start``/``emit_end`` are given only detections whose window ends in
    the half-open slice ``(emit_start, emit_end]`` are kept, so consecutive
    cron runs do not repeat windows built from the 22200 s lookback.
    """

    unknown = sorted(set(model_dirs) - set(MODEL_KEYS))
    if unknown:
        raise ValueError(
            f"unknown model dirs {unknown}; expected a subset of "
            f"{list(MODEL_KEYS)}"
        )
    if not model_dirs:
        raise ValueError(
            f"model_dirs must name at least one of {list(MODEL_KEYS)}"
        )
    if (emit_start is None) != (emit_end is None):
        raise ValueError("emit_start and emit_end must be given together")
    if emit_start is not None and emit_start >= emit_end:
        raise ValueError("emit_start must be before emit_end")

    from ndr.two_component import ML_ONLY_CONTRACT

    root_contracts: list[bool] = []
    for key in model_dirs:
        metadata_path = Path(model_dirs[key]) / "metadata.json"
        if not metadata_path.is_file():
            raise FileNotFoundError(metadata_path)
        metadata = ModelMetadata.model_validate_json(
            metadata_path.read_text(encoding="utf-8")
        )
        contract = metadata.training.get("ml_contract")
        if contract is not None and contract != ML_ONLY_CONTRACT:
            raise ValueError(
                f"{metadata_path}: unknown ml_contract {contract!r}"
            )
        root_contracts.append(contract == ML_ONLY_CONTRACT)
    if any(root_contracts) and not all(root_contracts):
        raise ValueError(
            "refusing a mixed legacy and zeek-ml-v1 model root"
        )
    ml_only = bool(root_contracts) and all(root_contracts)
    if ml_only and export_elk:
        raise ValueError(
            "--export-elk is not supported for standalone zeek-ml-v1 batch "
            "inference; ML alerts are analyst-only in the streaming sink"
        )

    runs_dir = Path(runs_dir)
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    detections_dir = workdir / "detections"
    _guard_outputs(workdir, detections_dir)
    detections_dir.mkdir(parents=True)

    events: dict[str, list[DetectionEvent]] = {}
    for detector in DETECTOR_KEYS:
        model_key = DETECTOR_MODELS[detector]
        if model_key not in model_dirs:
            continue
        out_path = detections_dir / DETECTOR_FILES[detector]
        events[detector] = score_snapshots(
            detector,
            runs_dir,
            Path(model_dirs[model_key]),
            out_path,
        )
        if emit_start is not None:
            kept = [
                event
                for event in events[detector]
                if emit_start < event.window.end <= emit_end
            ]
            _write_detections(out_path, kept)
            events[detector] = kept

    if ml_only:
        from ndr.stream.ml_alerts import build_ml_alerts

        alerts = build_ml_alerts(load_detections(detections_dir))
        write_alerts(alerts, workdir / "alerts.jsonl")
        exported = 0
    else:
        enrichment = load_enrichment(enrichment_path)
        alerts = build_alerts(load_detections(detections_dir), enrichment)
        write_alerts(alerts, workdir / "alerts.jsonl")

        exported = 0
        if export_elk:
            exported = export_alerts(alerts, ElkConfig.from_env())

    counts = {detector: len(events[detector]) for detector in events}
    summary = {
        "detectors": {
            detector: {"detections": counts[detector]}
            for detector in DETECTOR_KEYS
            if detector in counts
        },
        "missing_detectors": sorted(set(MODEL_KEYS) - set(model_dirs)),
        "total_detections": sum(counts.values()),
        "total_alerts": len(alerts),
        "exported_alerts": exported,
    }
    if ml_only:
        summary["ml_contract"] = ML_ONLY_CONTRACT
    (workdir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    return summary
