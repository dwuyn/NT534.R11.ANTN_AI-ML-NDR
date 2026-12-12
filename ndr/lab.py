"""Offline adapter for raw Zeek lab logs and the synthetic run contract."""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import re
import shutil
import subprocess
from collections import OrderedDict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, TextIO

import joblib
import numpy as np

from ndr.anomaly.train import train
from ndr.beacon.train import BEACON_SCORER_HEURISTIC, train_beacon
from ndr.brute.train import train_brute
from ndr.contracts import GroundTruthRun, ModelMetadata
from ndr.dns.train import train_dns_heuristic
from ndr.evaluation import detection_matches_run, evaluate
from ndr.features.calibration import (
    BenignCalibrator,
    InsufficientBenignWindows,
    calibrate_benign,
    zero_window_floor,
)
from ndr.lab_models import BENIGN_GROUP, LabDataset, train_supervised
from ndr.lateral.train import train_lateral
from ndr.reporting.model_card import write_model_card
from ndr.risk.engine import (
    build_alerts,
    load_detections,
    load_enrichment,
    write_alerts,
)
from ndr.risk.report import build_risk_report
from ndr.scan.train import train_scan
from ndr.splits import RunSplit, benign_runs, load_runs, load_splits
from ndr.two_component import (
    COMPONENTS,
    IFOREST_MODEL_NAME,
    SUPERVISED_MODEL_NAME,
    TWO_COMPONENT_SCORER,
    calibration_guard,
    calibration_iforest_filename,
    calibration_supervised_filename,
    component_levels,
    detector_features,
    feature_matrix,
    fit_iforest,
    iforest_filename,
    iforest_raw_scores,
    snapshots_for_run,
    supervised_filename,
    supervised_raw_scores,
)

LAB_LOG_TYPES = (
    "conn",
    "dns",
    "ssh",
    "ftp",
    "http",
    "files",
    "ssl",
    "intel",
    "smb_mapping",
    "smb_files",
    "dce_rpc",
    "notice",
    "eve",
)
LAB_LOG_FILENAMES = {
    "conn": ("conn.log", "conn.log.gz"),
    "dns": ("dns.log", "dns.log.gz"),
    "ssh": ("ssh.log", "ssh.log.gz"),
    "ftp": ("ftp.log", "ftp.log.gz"),
    "http": ("http.log", "http.log.gz"),
    "files": ("files.log", "files.log.gz"),
    "ssl": ("ssl.log", "ssl.log.gz"),
    "intel": ("intel.log", "intel.log.gz"),
    "smb_mapping": ("smb_mapping.log", "smb_mapping.log.gz"),
    "smb_files": ("smb_files.log", "smb_files.log.gz"),
    "dce_rpc": ("dce_rpc.log", "dce_rpc.log.gz"),
    "notice": ("notice.log", "notice.log.gz"),
    "eve": ("eve.json", "eve.json.gz"),
}
LAB_ATTACK_SCENARIOS = frozenset(
    {
        "port_scan",
        "brute_force",
        "c2_beaconing",
        "lateral_movement",
        "dns_tunneling",
    }
)
LAB_SUPPORTED_DETECTORS = frozenset({"D1", "D2", "D3", "D5", "D6", "D7"})
LAB_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
LAB_MODEL_DIRS = {
    "D1": "anomaly",
    "D2": "scan",
    "D3": "brute",
    "D5": "beacon",
    "D6": "lateral",
    "D7": "dns",
}
LAB_RUN_FILENAMES = {
    "D1": "conn.jsonl",
    "D2": "conn.jsonl",
    "D3": "ssh.jsonl",
    "D5": "conn.jsonl",
    "D6": "smb_mapping.jsonl",
    "D7": "dns.jsonl",
}
LAB_TWO_COMPONENT_DETECTORS = frozenset({"D2", "D3", "D5", "D6", "D7"})
LAB_RESOLVERS = frozenset({"10.77.0.30"})
LAB_FP_BUDGET_PER_DAY = 1.0
# R69: the lab corpus is much thinner than the public one, so a detector that
# uses the public window gate produces too few benign calibration windows to
# resolve the production FP budget. These per-detector overrides apply to lab
# training only; the public/prelab trainers keep their own defaults.
LAB_CALIBRATION: dict[str, dict[str, int]] = {
    # Every auth record can seed a window; the ``auth_fail_count >= 5`` guard
    # still gates alerts, exactly as the public D3 model does.
    "D3": {"min_events": 1},
    # A window holding >= 3 distinct names is still meaningful for D7.
    "D7": {"min_events": 3},
}


class LabTrainingRefused(ValueError):
    """The explicit split cannot train a supervised component.

    Raised for documented data refusals (no labelled attacks, no positive
    windows) so callers can skip the detector without masking trainer bugs.
    """


def load_lab_manifest(path: Path) -> list[GroundTruthRun]:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc.msg}") from exc
    if not isinstance(data, list):
        raise ValueError(f"{path}: expected a JSON list")

    runs: list[GroundTruthRun] = []
    seen: set[str] = set()
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"{path}[{index}]: expected a JSON object")
        try:
            run = GroundTruthRun.model_validate(item)
        except Exception as exc:
            raise ValueError(f"{path}[{index}]: {exc}") from exc
        if not LAB_RUN_ID_RE.fullmatch(run.run_id):
            raise ValueError(
                f"{path}[{index}]: invalid run_id {run.run_id!r}"
            )
        if run.run_id in seen:
            raise ValueError(f"{path}: duplicate run_id {run.run_id}")
        seen.add(run.run_id)
        if run.start_ts >= run.end_ts:
            raise ValueError(f"{run.run_id}: start_ts must be before end_ts")
        if run.kind == "attack" and run.scenario not in LAB_ATTACK_SCENARIOS:
            raise ValueError(
                f"{run.run_id}: unsupported lab attack scenario "
                f"{run.scenario!r}; D4 is out of lab scope"
            )
        for detector in run.expected_detection:
            if detector not in LAB_SUPPORTED_DETECTORS:
                raise ValueError(
                    f"{run.run_id}: unsupported detector {detector!r}"
                )
        runs.append(run)

    return sorted(runs, key=lambda run: (run.start_ts, run.run_id))


def _ensure_empty_directory(path: Path, label: str) -> None:
    if not path.exists():
        return
    if not path.is_dir():
        raise ValueError(f"{path}: {label} must be a directory")
    if next(path.iterdir(), None) is not None:
        raise ValueError(f"{path}: {label} must be empty")


def _eve_timestamp(path: Path, lineno: int, event: dict) -> float:
    """Suricata eve lines carry an ISO ``timestamp`` but no numeric ``ts``."""

    raw = event.get("timestamp")
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"{path}:{lineno}: missing or invalid timestamp")
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ValueError(f"{path}:{lineno}: invalid timestamp: {raw}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _parse_raw_event(
    path: Path, lineno: int, line: str, log_type: str = ""
) -> dict:
    try:
        event = json.loads(line)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}:{lineno}: invalid JSON: {exc.msg}") from exc
    if not isinstance(event, dict):
        raise ValueError(f"{path}:{lineno}: expected a JSON object")
    if log_type == "eve":
        event["ts"] = _eve_timestamp(path, lineno, event)
    timestamp = event.get("ts")
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, (int, float))
        or not math.isfinite(float(timestamp))
    ):
        raise ValueError(f"{path}:{lineno}: missing or invalid ts")
    return event


class _BoundedLogWriters:
    """Append-only run log writers with a bounded number of open files.

    The D1 public corpus holds hundreds of runs; one handle per
    (run, log type) would exceed the per-process file limit. Handles open
    lazily in append mode and the least recently used is closed past
    ``max_open``.
    """

    def __init__(self, out_dir: Path, max_open: int = 256) -> None:
        if max_open < 1:
            raise ValueError(f"max_open must be >= 1, got {max_open}")
        self._out_dir = out_dir
        self._max_open = max_open
        self._handles: OrderedDict[tuple[str, str], TextIO] = OrderedDict()

    def write(self, run_id: str, log_type: str, line: str) -> None:
        key = (run_id, log_type)
        handle = self._handles.pop(key, None)
        if handle is None:
            handle = (self._out_dir / run_id / f"{log_type}.jsonl").open(
                "a", encoding="utf-8"
            )
        self._handles[key] = handle
        handle.write(line)
        if len(self._handles) > self._max_open:
            _, oldest = self._handles.popitem(last=False)
            oldest.close()

    def close(self) -> None:
        for handle in self._handles.values():
            handle.close()
        self._handles.clear()


def prepare_lab_runs(
    raw_roots: Sequence[Path],
    manifest: Sequence[GroundTruthRun],
    out_dir: Path,
    require_events: bool = True,
    max_open_files: int = 256,
) -> list[Path]:
    roots = [Path(root) for root in raw_roots]
    for root in roots:
        if not root.is_dir():
            raise ValueError(f"{root}: raw log directory not found")

    out_dir = Path(out_dir)
    existed = out_dir.exists()
    _ensure_empty_directory(out_dir, "output directory")
    if not existed:
        out_dir.mkdir(parents=True)

    runs = sorted(manifest, key=lambda run: (run.start_ts, run.run_id))
    for run in runs:
        (out_dir / run.run_id).mkdir()

    counts = {run.run_id: 0 for run in runs}
    # Zeek reuses one uid across many dns/http/... transactions, so only the
    # serialized event identifies a duplicate (overlapping raw roots). Store
    # a fixed-size digest per (run, log type) to keep memory bounded.
    seen: dict[tuple[str, str], set[bytes]] = {}
    files_found = False

    for run in runs:
        for log_type in LAB_LOG_TYPES:
            (out_dir / run.run_id / f"{log_type}.jsonl").write_text(
                "", encoding="utf-8"
            )
    writers = _BoundedLogWriters(out_dir, max_open=max_open_files)
    try:
        for root in roots:
            for log_type, filenames in LAB_LOG_FILENAMES.items():
                for filename in filenames:
                    path = root / filename
                    if not path.is_file():
                        continue
                    files_found = True
                    opener = gzip.open if path.suffix == ".gz" else open
                    with opener(path, "rt", encoding="utf-8") as handle:
                        for lineno, line in enumerate(handle, start=1):
                            if not line.strip():
                                continue
                            event = _parse_raw_event(path, lineno, line, log_type)
                            timestamp = float(event["ts"])
                            serialized = json.dumps(event, sort_keys=True)
                            digest = hashlib.blake2b(
                                serialized.encode("utf-8"), digest_size=16
                            ).digest()
                            for run in runs:
                                if not (
                                    run.start_ts.timestamp()
                                    <= timestamp
                                    < run.end_ts.timestamp()
                                ):
                                    continue
                                bucket = seen.setdefault(
                                    (run.run_id, log_type), set()
                                )
                                if digest in bucket:
                                    continue
                                bucket.add(digest)
                                writers.write(
                                    run.run_id, log_type, serialized + "\n"
                                )
                                counts[run.run_id] += 1

        if not files_found:
            raise ValueError(
                f"no supported Zeek log files under {', '.join(map(str, roots))}"
            )
        if require_events:
            for run in runs:
                if counts[run.run_id] == 0:
                    raise ValueError(
                        f"{run.run_id}: no supported events in manifest window"
                    )
        for run in runs:
            (out_dir / run.run_id / "run.json").write_text(
                run.model_dump_json(indent=2), encoding="utf-8"
            )
    except Exception:
        if not existed and out_dir.exists():
            shutil.rmtree(out_dir, ignore_errors=True)
        raise
    finally:
        writers.close()

    return [out_dir / run.run_id for run in sorted(runs, key=lambda item: item.run_id)]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_commit() -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=Path(__file__).resolve().parent,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        return "unknown"
    return result.stdout.strip() or "unknown"


def _require_lab_splits(splits: Mapping[str, RunSplit]) -> None:
    """Reject unknown detectors; a manifest may omit detectors it cannot run."""

    extra = sorted(set(splits) - set(LAB_MODEL_DIRS))
    if extra:
        raise ValueError(
            "lab split manifest names unknown detectors "
            f"{extra}; expected a subset of {sorted(LAB_MODEL_DIRS)}"
        )
    if not splits:
        raise ValueError("lab split manifest must define at least one detector")


def _write_sha256sums(out_dir: Path) -> None:
    lines: list[str] = []
    for path in sorted(out_dir.rglob("*")):
        if not path.is_file() or path.name == "SHA256SUMS":
            continue
        relative = path.relative_to(out_dir).as_posix()
        lines.append(f"{_sha256_file(path)}  {relative}")
    (out_dir / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="utf-8")


def train_or_skip(
    split: RunSplit, out_dir: Path, train_fn, **train_kwargs
) -> tuple[ModelMetadata | None, dict]:
    """Train one detector, or report why its calibration sample is too small.

    A corpus shorter than ``max(2, components) / alpha`` benign windows cannot
    resolve the production FP budget. That resolution failure skips the
    detector with the measured counts instead of fabricating a model; every
    other error propagates.
    """

    try:
        model = train_fn(split, out_dir=out_dir, **train_kwargs)
    except InsufficientBenignWindows as exc:
        return None, {
            "status": "skipped",
            "reason": (
                "insufficient benign windows for calibration: "
                f"{exc.got} < {exc.need}"
            ),
        }
    return model, {
        "model": model.model_name,
        "threshold": model.threshold,
        "metrics": model.metrics,
    }


def _train_baseline(
    detector: str,
    split: RunSplit,
    out_dir: Path,
    seed: int,
    fp_budget_per_day: float,
    resolvers: Collection[str],
    min_events: int | None = None,
) -> ModelMetadata:
    """Build the detector profile and legacy artifacts the lab model reuses.

    ``min_events`` overrides the detector's window gate when the lab
    calibration table sets one; it is stored in the metadata so the
    two-component snapshot builder uses the same gate.
    """

    if detector == "D2":
        return train_scan(
            split, out_dir, fp_budget_per_day=fp_budget_per_day
        )
    if detector == "D3":
        extra = {} if min_events is None else {"min_events": min_events}
        return train_brute(
            split,
            out_dir,
            fp_budget_per_day=fp_budget_per_day,
            **extra,
        )
    if detector == "D5":
        # The lab path fits its own supervised/iforest pair below; the D5
        # heuristic trainer only builds the baseline and level metadata.
        return train_beacon(
            split,
            out_dir,
            seed=seed,
            fp_budget_per_day=fp_budget_per_day,
            scorer=BEACON_SCORER_HEURISTIC,
        )
    if detector == "D6":
        return train_lateral(
            split,
            out_dir,
            seed=seed,
            fp_budget_per_day=fp_budget_per_day,
        )
    if detector == "D7":
        extra = {} if min_events is None else {"min_events": min_events}
        return train_dns_heuristic(
            split,
            out_dir,
            fp_budget_per_day=fp_budget_per_day,
            resolvers=resolvers,
            **extra,
        )
    raise ValueError(f"detector {detector!r} has no two-component baseline trainer")


def _lab_rows(
    detector: str,
    split: RunSplit,
    out_dir: Path,
    features: Sequence[str],
    metadata: ModelMetadata,
    level: str | None = None,
) -> tuple[LabDataset, list[GroundTruthRun], list[GroundTruthRun]]:
    """Assemble train rows in event-time order with attack variant groups."""

    runs = load_runs(split.train, LAB_RUN_FILENAMES[detector])
    benign = [(run, path) for run, path in runs if run.kind == "benign"]
    attacks = [
        (run, path)
        for run, path in runs
        if run.kind == "attack" and detector in run.expected_detection
    ]
    if not benign:
        raise InsufficientBenignWindows(detector, 1, 0)
    if not attacks:
        raise LabTrainingRefused(
            f"{detector}: train split has no labelled attack runs; "
            "the supervised component needs both classes"
        )

    ordered = sorted(
        benign + attacks, key=lambda item: (item[0].start_ts, item[0].run_id)
    )
    matrix_rows: list[list[float]] = []
    labels: list[int] = []
    groups: list[str] = []
    for run, data_path in ordered:
        snapshots = snapshots_for_run(
            detector,
            out_dir,
            data_path.parent,
            metadata,
            level=level,
        )
        for snapshot in snapshots:
            label = (
                1
                if run.kind == "attack"
                and snapshot.entity.src_ip == run.attacker_ip
                else 0
            )
            group = run.variant if label == 1 else BENIGN_GROUP
            if label == 1 and group == BENIGN_GROUP:
                raise LabTrainingRefused(
                    f"{run.run_id}: attack windows must carry a variant "
                    "group, not 'benign'"
                )
            matrix_rows.append([snapshot.features[name] for name in features])
            labels.append(label)
            groups.append(group)
    if not any(label == 1 for label in labels):
        raise LabTrainingRefused(
            f"{detector}: no attack window belongs to an attack run's "
            "attacker address; refusing a supervised model without positives"
        )
    if not any(label == 0 for label in labels):
        raise InsufficientBenignWindows(detector, 2, 0)
    dataset = LabDataset(
        matrix=np.asarray(matrix_rows, dtype=float),
        labels=np.asarray(labels, dtype=int),
        groups=groups,
        feature_names=list(features),
    )
    return dataset, [run for run, _ in benign], [run for run, _ in attacks]


@dataclass(frozen=True)
class TwoComponentFit:
    """In-memory artifacts fitted by :func:`_fit_two_component`."""

    metadata: ModelMetadata
    features: tuple[str, ...]
    supervised: dict[str | None, Any]
    iforest: dict[str | None, Any]
    calibration_supervised: dict[str | None, BenignCalibrator]
    calibration_iforest: dict[str | None, BenignCalibrator]
    thresholds: dict[str | None, float]


def _fit_two_component(
    detector: str,
    split: RunSplit,
    out_dir: Path,
    seed: int,
    fp_budget_per_day: float,
    *,
    features: Sequence[str] | None = None,
    baseline_dir: Path | None = None,
    persist: bool = True,
) -> TwoComponentFit:
    """Fit the supervised/Isolation-Forest pair on an explicit feature list.

    ``baseline_dir`` holds the detector's snapshot baselines and metadata;
    ``out_dir`` receives the artifacts when ``persist`` is true. The lab
    evaluator calls this with ``features`` stripped of ``l0_*`` and
    ``persist=False`` so the no-layer-0 ablation differs from the full arm
    only by its feature list, never by its training or calibration data.
    """

    feature_names = (
        tuple(features)
        if features is not None
        else tuple(detector_features(detector))
    )
    baseline = Path(out_dir) if baseline_dir is None else Path(baseline_dir)
    metadata = ModelMetadata.model_validate_json(
        (baseline / "metadata.json").read_text(encoding="utf-8")
    )
    calibration_runs = benign_runs(
        load_runs(split.calibration, LAB_RUN_FILENAMES[detector]),
        "calibration",
    )
    guard = calibration_guard(
        detector, min_events=metadata.training.get("min_events")
    )
    levels = component_levels(detector)
    calibration_levels: dict[str, dict] = {}
    thresholds: dict[str | None, float] = {}
    supervised_models: dict[str | None, Any] = {}
    iforest_models: dict[str | None, Any] = {}
    calibrated_supervised: dict[str | None, BenignCalibrator] = {}
    calibrated_iforest: dict[str | None, BenignCalibrator] = {}
    benign_train: list[GroundTruthRun] = []
    attack_train: list[GroundTruthRun] = []
    level_windows: dict[str, int] = {}
    total_supervised_metrics: list[float] = []

    for level in levels or (None,):
        dataset, benign_train, attack_train = _lab_rows(
            detector, split, baseline, feature_names, metadata, level=level
        )
        benign_mask = dataset.labels == 0
        iforest = fit_iforest(dataset.matrix[benign_mask])
        supervised, metrics = train_supervised(dataset)
        total_supervised_metrics.append(metrics["pr_auc"])

        calibration_snapshots = []
        for _, data_path in calibration_runs:
            calibration_snapshots.extend(
                snapshots_for_run(
                    detector,
                    baseline,
                    data_path.parent,
                    metadata,
                    level=level,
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
        level_windows[str(level)] = len(eligible)
        if not eligible:
            raise InsufficientBenignWindows(
                detector,
                zero_window_floor(COMPONENTS),
                len(calibration_snapshots),
            )
        matrix = feature_matrix(eligible, feature_names)
        run_records = [run for run, _ in calibration_runs]
        calibrator_supervised, threshold = calibrate_benign(
            supervised_raw_scores(supervised, matrix),
            run_records,
            f"{detector}{_level_label(level)}-{SUPERVISED_MODEL_NAME}",
            fp_budget_per_day,
            components=COMPONENTS,
        )
        calibrator_iforest, _ = calibrate_benign(
            iforest_raw_scores(iforest, matrix),
            run_records,
            f"{detector}{_level_label(level)}-{IFOREST_MODEL_NAME}",
            fp_budget_per_day,
            components=COMPONENTS,
        )

        if persist:
            joblib.dump(supervised, out_dir / supervised_filename(level))
            joblib.dump(iforest, out_dir / iforest_filename(level))
            calibrator_supervised.save(
                out_dir / calibration_supervised_filename(level)
            )
            calibrator_iforest.save(
                out_dir / calibration_iforest_filename(level)
            )
        supervised_models[level] = supervised
        iforest_models[level] = iforest
        calibrated_supervised[level] = calibrator_supervised
        calibrated_iforest[level] = calibrator_iforest
        thresholds[level] = float(threshold)
        level_calibration = {
            "alpha": float(
                calibrator_supervised.summary(fp_budget_per_day)["alpha"]
            ),
            "benign_windows": float(len(calibration_snapshots)),
        }
        if guard is not None:
            level_calibration["guard_eligible_windows"] = float(len(eligible))
        calibration_levels[str(level)] = level_calibration

    if levels:
        calibration: dict = {"m": float(COMPONENTS), "levels": calibration_levels}
        threshold = thresholds[levels[-1]]
    else:
        calibration = {
            "m": float(COMPONENTS),
            **calibration_levels["None"],
        }
        threshold = thresholds[None]

    training = dict(metadata.training)
    training.update(
        {
            "detector": detector,
            "components": COMPONENTS,
            "calibration_source": "lab",
            "runs": [run.run_id for run in benign_train],
            "attack_runs": [run.run_id for run in attack_train],
            "iforest_runs": [run.run_id for run in benign_train],
            "calibration_runs": [
                run.run_id for run, _ in calibration_runs
            ],
            "calibration_windows": sum(level_windows.values()),
            "fp_budget_per_day": fp_budget_per_day,
            "seed": seed,
            "component_windows": level_windows,
        }
    )
    if guard is not None:
        training["calibration_guard_windows"] = sum(
            int(level["guard_eligible_windows"])
            for level in calibration_levels.values()
        )
    updated = metadata.model_copy(
        update={
            "created_at": datetime.now(UTC),
            "features": list(feature_names),
            "scorer": TWO_COMPONENT_SCORER,
            "calibration_source": "lab",
            "threshold": float(threshold),
            "calibration": calibration,
            "training": training,
            "metrics": {
                **metadata.metrics,
                "supervised_pr_auc": sum(total_supervised_metrics)
                / len(total_supervised_metrics),
            },
        }
    )
    if persist:
        (out_dir / "metadata.json").write_text(
            updated.model_dump_json(indent=2), encoding="utf-8"
        )
    return TwoComponentFit(
        metadata=updated,
        features=feature_names,
        supervised=supervised_models,
        iforest=iforest_models,
        calibration_supervised=calibrated_supervised,
        calibration_iforest=calibrated_iforest,
        thresholds=thresholds,
    )


def _level_label(level: str | None) -> str:
    return "" if level is None else f"-{level}"


def train_lab_detector(
    detector: str,
    split: RunSplit,
    out_dir: Path,
    seed: int = 42,
    fp_budget_per_day: float = LAB_FP_BUDGET_PER_DAY,
    resolvers: Collection[str] = LAB_RESOLVERS,
) -> ModelMetadata:
    """Train one lab detector, including its two components for D2–D7.

    D1 keeps the single Isolation Forest model. Every other detector first
    builds its environment baseline through the existing trainer, then fits a
    LightGBM supervised component and an Isolation Forest on the same full
    feature vector and calibrates both on held-out benign windows (guard
    eligible only for D5/D7).
    """

    out_dir = Path(out_dir)
    if detector == "D1":
        return train(split, out_dir, seed=seed)
    if detector not in LAB_TWO_COMPONENT_DETECTORS:
        raise ValueError(f"unsupported lab detector {detector!r}")
    _train_baseline(
        detector,
        split,
        out_dir,
        seed,
        fp_budget_per_day,
        tuple(resolvers),
        min_events=LAB_CALIBRATION.get(detector, {}).get("min_events"),
    )
    return _fit_two_component(
        detector, split, out_dir, seed, fp_budget_per_day
    ).metadata


def train_lab_models(
    runs_root: Path,
    splits_path: Path,
    out_dir: Path,
    seed: int = 42,
    resolvers: Collection[str] = LAB_RESOLVERS,
) -> dict:
    """Train the lab detectors present in an explicit split manifest.

    Writes ``MANIFEST.json`` (git commit, split hash, per-model scorer and
    calibration), one model card per trained detector, and ``SHA256SUMS`` for
    every artifact. Detectors whose calibration sample cannot resolve the
    production FP budget are recorded as skipped and produce no model dir.
    """

    runs_root = Path(runs_root)
    splits_path = Path(splits_path)
    out_dir = Path(out_dir)
    splits = load_splits(splits_path, runs_root)
    _require_lab_splits(splits)
    _ensure_empty_directory(out_dir, "models directory")
    out_dir.mkdir(parents=True, exist_ok=True)

    commit = _git_commit()
    models: dict[str, dict] = {}
    for detector, model_name in LAB_MODEL_DIRS.items():
        if detector not in splits:
            continue
        model_dir = out_dir / model_name
        model, entry = train_or_skip(
            splits[detector],
            model_dir,
            partial(train_lab_detector, detector),
            seed=seed,
            resolvers=tuple(resolvers),
        )
        if model is None:
            models[model_name] = {"detector": detector, **entry}
            continue
        models[model_name] = {
            "detector": detector,
            "model": model.model_name,
            "threshold": model.threshold,
            "scorer": model.scorer,
            "calibration": model.calibration,
            "metrics": model.metrics,
        }
        write_model_card(model_dir, out_dir / "cards" / f"{model_name}.md")

    manifest = {
        "commit": commit,
        "created_at": datetime.now(UTC).isoformat(),
        "splits_sha256": _sha256_file(splits_path),
        "models": models,
    }
    (out_dir / "MANIFEST.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _write_sha256sums(out_dir)
    return manifest


def _stage_report_runs(
    workdir: Path, splits: Mapping[str, RunSplit]
) -> dict[str, Path]:
    staging: dict[str, Path] = {}
    for detector in LAB_MODEL_DIRS:
        if detector not in splits:
            continue
        stage = workdir / "report-runs" / detector
        stage.mkdir(parents=True, exist_ok=True)
        for run_dir in splits[detector].report:
            destination = stage / run_dir.name
            if destination.exists() or destination.is_symlink():
                raise ValueError(
                    f"{detector}: duplicate report run {run_dir.name}"
                )
            destination.symlink_to(run_dir.resolve())
        staging[detector] = stage
    return staging


def _score_lab_model(
    detector: str,
    model_dir: Path,
    staging_dir: Path,
    out_path: Path,
) -> list:
    """Score a lab model through the shared runtime dispatch."""

    from ndr.runtime import score_snapshots

    return score_snapshots(detector, staging_dir, model_dir, out_path)


def run_lab_eval(
    runs_root: Path,
    splits_path: Path,
    models_dir: Path,
    workdir: Path,
    enrichment_path: Path | None = None,
) -> dict:
    """Score only the report split of each trained lab detector.

    The report runs are staged as symlinks under ``workdir/report-runs/<D>``
    so each scorer only sees its own detector's held-out runs. The summary
    holds the §7.2 :func:`ndr.evaluation.evaluate` output per detector and
    over their union; detectors without a trained model are listed as skipped.
    """

    runs_root = Path(runs_root)
    splits_path = Path(splits_path)
    models_dir = Path(models_dir)
    workdir = Path(workdir)
    splits = load_splits(splits_path, runs_root)
    _require_lab_splits(splits)

    manifest_path = models_dir / "MANIFEST.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    splits_sha256 = _sha256_file(splits_path)
    recorded_sha256 = manifest.get("splits_sha256")
    if recorded_sha256 != splits_sha256:
        raise ValueError(
            f"{manifest_path}: splits_sha256 {recorded_sha256!r} does not "
            f"match {splits_sha256} for {splits_path}"
        )
    manifest_models = (
        manifest["models"] if isinstance(manifest.get("models"), dict) else {}
    )

    _ensure_empty_directory(workdir, "workdir")
    workdir.mkdir(parents=True, exist_ok=True)

    detections_dir = workdir / "detections"
    detections_dir.mkdir(parents=True, exist_ok=True)
    staging = _stage_report_runs(workdir, splits)
    enrichment = load_enrichment(enrichment_path)

    detectors: dict[str, dict] = {}
    skipped: list[dict[str, str]] = [
        {"detector": detector, "reason": "not in split manifest"}
        for detector in LAB_MODEL_DIRS
        if detector not in splits
    ]
    all_events = []
    records_by_id: dict[str, GroundTruthRun] = {}
    report_runs: dict[str, list[GroundTruthRun]] = {}

    for detector in LAB_MODEL_DIRS:
        if detector not in splits:
            continue
        report_dirs = splits[detector].report
        if not report_dirs:
            raise ValueError(f"split for {detector} has no report runs")
        report_runs[detector] = [
            record
            for record, _ in load_runs(report_dirs, LAB_RUN_FILENAMES[detector])
        ]

    for detector, model_name in LAB_MODEL_DIRS.items():
        if detector not in splits:
            continue
        model_dir = models_dir / model_name
        if not (model_dir / "metadata.json").is_file():
            reason = manifest_models.get(model_name, {}).get(
                "reason", "model not trained"
            )
            skipped.append({"detector": detector, "reason": reason})
            continue
        runs = report_runs[detector]
        events = _score_lab_model(
            detector,
            model_dir,
            staging[detector],
            detections_dir / f"{model_name}.jsonl",
        )
        alerts = build_alerts(events, enrichment)
        metrics = evaluate(alerts, events, runs)
        if detector == "D1":
            # D1 is corroboration-only (spec §5.5): report its window-level
            # FP/day, and keep its attack runs out of the aggregate metrics.
            detectors[detector] = {
                "model": model_name,
                "runs": [record.run_id for record in runs],
                "corroboration_only": True,
                "detector_fp_per_day": metrics["detector_fp_per_day"],
            }
            attack_runs = [record for record in runs if record.kind == "attack"]
            all_events.extend(
                event
                for event in events
                if not any(
                    detection_matches_run(event, run) for run in attack_runs
                )
            )
            for record in runs:
                if record.kind != "attack":
                    records_by_id.setdefault(record.run_id, record)
            continue
        metrics["runs"] = [record.run_id for record in runs]
        metrics["model"] = model_name
        detectors[detector] = metrics
        all_events.extend(events)
        for record in runs:
            records_by_id.setdefault(record.run_id, record)

    alerts_path = workdir / "alerts.jsonl"
    if detectors:
        total_records = list(records_by_id.values())
        total_alerts = build_alerts(all_events, enrichment)
        total: dict | None = evaluate(total_alerts, all_events, total_records)
        total["runs"] = [record.run_id for record in total_records]
        total["detectors"] = sorted(detectors)
    else:
        total = None
        total_alerts = []

    write_alerts(total_alerts, alerts_path)
    summary: dict = {
        "detectors": detectors,
        "skipped": skipped,
        "total": total,
    }
    if detectors:
        summary["risk"] = build_risk_report(
            alerts_path=alerts_path,
            input_dir=detections_dir,
            out_path=workdir / "risk.md",
        )

    (workdir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )

    lines = ["# Lab NDR evaluation", ""]
    if detectors:
        lines.extend(
            [
                "| detector | model | runs | run_recall | alert_fp_per_day | detector_fp_per_day |",
                "|---|---|---:|---:|---:|---:|",
            ]
        )
        for detector, entry in detectors.items():
            detector_fp = sum(
                item["value"] for item in entry["detector_fp_per_day"].values()
            )
            corroboration_only = entry.get("corroboration_only", False)
            run_recall = (
                "-"
                if corroboration_only
                else f"{entry['run_recall']['value']:.2f}"
            )
            alert_fp = (
                "-"
                if corroboration_only
                else f"{entry['alert_fp_per_day']['value']:.2f}"
            )
            lines.append(
                f"| {detector} | {entry['model']} | {len(entry['runs'])} | "
                f"{run_recall} | {alert_fp} | {detector_fp:.2f} |"
            )
    else:
        lines.append("No detector trained; report metrics are null.")
    if skipped:
        lines.extend(["", "## Skipped detectors", ""])
        for entry in skipped:
            lines.append(f"- {entry['detector']}: {entry['reason']}")
    (workdir / "lab.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary
