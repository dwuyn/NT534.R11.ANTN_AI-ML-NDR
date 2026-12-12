"""Five-arm evaluation of the lab-v3 report split (spec §7.1).

The harness compares the teammate's Zeek notices and Suricata alerts with the
heuristic baseline, the Isolation Forest component alone and the full
supervised+forest model on the same report runs. The split file is the
variant→``train|report`` map written for collection; attack runs follow that
map, while benign runs belong to a day window only when their local start date
is a report day (days 3–5 are the held-out calibration days).

Every arm produces ``AlertEvent``s and is scored through the same
:func:`ndr.evaluation.evaluate` contract, so recall (Wilson), FP/day (Poisson)
and MTTD come from one implementation. ``match_budget`` re-scores the model
arms at the Zeek arm's observed FP/day on the same benign runs, or at ``F = 1``
when that arm produced no false positive.

The heuristic arm never goes through a model dir: the two-component models
refuse the legacy scorers (R32), so their snapshots are scored directly with
:mod:`ndr.features.heuristics` and the guard-filtered calibrators the baseline
trainer stored beside the components (R17b, R44).
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np

from ndr.contracts import (
    AlertEvent,
    DetectionEvent,
    FeatureSnapshot,
    GroundTruthRun,
    ModelInfo,
    ModelMetadata,
    Rarity,
    ResponseRecommendation,
    RuleInfo,
)
from ndr.evaluation import evaluate
from ndr.features.calibration import (
    BenignCalibrator,
    InsufficientBenignWindows,
    calibrate_benign,
    score_rows,
)
from ndr.features.heuristics import (
    beacon_heuristic_score,
    brute_contributions,
    dns_contributions,
    lateral_contributions,
    raw_score,
    scan_contributions,
)
from ndr.lab import LAB_RESOLVERS
from ndr.lab_models import BENIGN_GROUP, LabDataset, train_supervised
from ndr.risk.engine import build_alerts
from ndr.runtime import DETECTOR_MODELS, model_dirs_from_root
from ndr.splits import observed_days
from ndr.two_component import (
    COMPONENTS,
    TWO_COMPONENT_SCORER,
    calibration_guard,
    calibration_iforest_filename,
    component_levels,
    detector_features,
    event_guard,
    feature_matrix,
    fit_iforest,
    has_two_component,
    iforest_filename,
    iforest_raw_scores,
    score_two_component,
    snapshots_for_run,
    supervised_raw_scores,
    two_component_p_values,
)

ZEEK_ARM = "zeek_script"
SURICATA_ARM = "suricata"
HEURISTIC_ARM = "heuristic"
IFOREST_ARM = "iforest_only"
FULL_ARM = "full"
NO_LAYER0_ARM = "full_no_layer0"

#: Arms whose alerts are read straight from the corpus's layer-0 logs.
PSEUDO_ARMS = (ZEEK_ARM, SURICATA_ARM)
#: Arms whose alerts need a trained two-component model dir.
MODEL_ARMS = (HEURISTIC_ARM, IFOREST_ARM, FULL_ARM, NO_LAYER0_ARM)
ARM_NAMES = PSEUDO_ARMS + MODEL_ARMS

#: Model dirs with these keys hold the lab detectors this harness scores.
DETECTOR_ORDER = ("D2", "D3", "D5", "D6", "D7")

_RULE_INFO = {
    "D2": ("NDR-ML-SCAN-001", "ML Port Scan"),
    "D3": ("NDR-ML-BRUTE-001", "ML Brute Force"),
    "D5": ("NDR-ML-BEACON-001", "ML C2 Beaconing"),
    "D6": ("NDR-ML-LATERAL-001", "ML Lateral Movement"),
    "D7": ("NDR-ML-DNS-001", "ML DNS Tunneling"),
}


@dataclass(frozen=True)
class _Run:
    record: GroundTruthRun
    path: Path


@dataclass(frozen=True)
class _CorpusSplit:
    """Runs selected for report scoring plus the ablation's training data."""

    report: tuple[_Run, ...]
    benign: tuple[_Run, ...]
    attacks: tuple[_Run, ...]
    train_benign: tuple[_Run, ...]
    train_attacks: tuple[_Run, ...]
    calibration: tuple[_Run, ...]
    calibration_source: str
    report_days: tuple[date, ...]
    train_days: tuple[date, ...]


@dataclass
class _Signals:
    """One arm's alerts and the run kinds behind them."""

    alerts: list[AlertEvent] = field(default_factory=list)
    detections: list[DetectionEvent] = field(default_factory=list)
    kinds: dict[str, str] = field(default_factory=dict)
    excluded_resolver: int = 0


@dataclass
class _Ablation:
    """The ``no_layer0`` full-arm variant, fitted without ``l0_*`` columns."""

    features: tuple[str, ...]
    supervised: dict[str | None, Any]
    iforest: dict[str | None, Any]
    calibration_supervised: dict[str | None, BenignCalibrator]
    calibration_iforest: dict[str | None, BenignCalibrator]
    thresholds: dict[str | None, float]


class _AblationUnavailable(Exception):
    """The report corpus cannot fit the ``no_layer0`` ablation."""


def _iter_jsonl(path: Path) -> Iterator[dict[str, Any]]:
    if not path.is_file():
        return
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                yield payload


def _epoch(value: Any) -> float | None:
    """Epoch seconds from a prepared numeric ``ts`` or raw ISO timestamp."""

    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _load_corpus(corpus: Path) -> list[_Run]:
    manifests = sorted(Path(corpus).glob("**/run.json"))
    if not manifests:
        raise ValueError(f"{corpus}: no run.json under the corpus root")
    runs: list[_Run] = []
    seen: set[str] = set()
    for manifest in manifests:
        try:
            record = GroundTruthRun.model_validate_json(
                manifest.read_text(encoding="utf-8")
            )
        except Exception as exc:
            raise ValueError(f"{manifest}: {exc}") from exc
        if record.run_id in seen:
            raise ValueError(f"{manifest}: duplicate run_id {record.run_id!r}")
        seen.add(record.run_id)
        runs.append(_Run(record, manifest.parent))
    return runs


def _load_variant_splits(path: Path) -> dict[str, str]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    variants = payload.get("variants") if isinstance(payload, dict) else None
    if not isinstance(variants, dict):
        raise TypeError(
            f"{path}: expected an object with a 'variants' mapping"
        )
    splits: dict[str, str] = {}
    for variant, section in variants.items():
        if section not in {"train", "report"}:
            raise ValueError(
                f"{path}: variant {variant!r} maps to {section!r}; "
                "expected 'train' or 'report'"
            )
        splits[str(variant)] = str(section)
    return splits


def _run_day(run: GroundTruthRun) -> date:
    """Local collection day of a run; the generator schedules on local time."""

    return run.start_ts.astimezone().date()


def _run_is_evasive(run: GroundTruthRun) -> bool:
    for part in run.notes.replace(";", " ").split():
        key, separator, value = part.partition("=")
        if separator and key.strip().lower() == "evasive":
            return value.strip().lower() in {"true", "1", "yes"}
    return False


def _split_corpus(
    runs: Sequence[_Run], variants: dict[str, str]
) -> _CorpusSplit:
    attacks = [run for run in runs if run.record.kind == "attack"]
    unknown = sorted(
        {run.record.variant for run in attacks} - set(variants)
    )
    if unknown:
        raise ValueError(
            "split file does not classify attack variant(s): "
            + ", ".join(unknown)
        )
    report_attacks = [
        run for run in attacks if variants[run.record.variant] == "report"
    ]
    train_attacks = [
        run for run in attacks if variants[run.record.variant] == "train"
    ]
    if not report_attacks:
        raise ValueError("split file names no report attack runs")

    benign = [run for run in runs if run.record.kind == "benign"]
    report_days = {_run_day(run.record) for run in report_attacks}
    train_days = {_run_day(run.record) for run in train_attacks}
    report_benign = [
        run for run in benign if _run_day(run.record) in report_days
    ]
    if not report_benign:
        raise ValueError(
            "no benign runs on the report days "
            f"{sorted(day.isoformat() for day in report_days)}"
        )
    train_benign = [
        run for run in benign if _run_day(run.record) in train_days
    ]
    calibration = [
        run
        for run in benign
        if _run_day(run.record) not in report_days | train_days
    ]
    calibration_source = "held-out"
    if not calibration:
        # A corpus without the dedicated calibration days still supports the
        # ablation, at the cost of fitting its calibrators on train benign.
        calibration = train_benign
        calibration_source = "train"

    return _CorpusSplit(
        report=tuple(report_benign + report_attacks),
        benign=tuple(report_benign),
        attacks=tuple(report_attacks),
        train_benign=tuple(train_benign),
        train_attacks=tuple(train_attacks),
        calibration=tuple(calibration),
        calibration_source=calibration_source,
        report_days=tuple(sorted(report_days)),
        train_days=tuple(sorted(train_days)),
    )


def _pseudo_alert(
    key: str, ts: float, src: str, dst: str | None, reason: str
) -> AlertEvent:
    when = datetime.fromtimestamp(ts, UTC)
    entities = {"src_ip": src}
    if dst:
        entities["dst_ip"] = dst
    return AlertEvent(
        timestamp=when,
        first_seen=when,
        last_seen=when,
        alert_id=key,
        risk=50,
        level="medium",
        count=1,
        reasons=[reason],
        entities=entities,
        evidence={"detections": [key]},
        response=ResponseRecommendation(
            recommended="investigate",
            auto_action=None,
            approval_required=True,
        ),
    )


def _peer(payload: dict[str, Any]) -> str | None:
    value = payload.get("dst") or payload.get("id.resp_h")
    if not isinstance(value, str) or value in {"", "0.0.0.0"}:
        return None
    return value


def _zeek_signals(runs: Sequence[_Run]) -> _Signals:
    signals = _Signals()
    for run in runs:
        for index, payload in enumerate(
            _iter_jsonl(run.path / "notice.jsonl")
        ):
            ts = _epoch(payload.get("ts"))
            src = payload.get("src") or payload.get("id.orig_h")
            note = payload.get("note")
            if (
                ts is None
                or not isinstance(note, str)
                or not note.startswith("NDR::")
            ):
                continue
            if not isinstance(src, str) or not src:
                continue
            if src in LAB_RESOLVERS:
                signals.excluded_resolver += 1
                continue
            key = f"{run.record.run_id}#zeek#{index}"
            signals.alerts.append(
                _pseudo_alert(key, ts, src, _peer(payload), note)
            )
            signals.kinds[key] = run.record.kind
    return signals


def _suricata_signals(runs: Sequence[_Run]) -> _Signals:
    signals = _Signals()
    for run in runs:
        for index, payload in enumerate(
            _iter_jsonl(run.path / "eve.jsonl")
        ):
            if payload.get("event_type") != "alert":
                continue
            ts = _epoch(payload.get("ts")) or _epoch(
                payload.get("timestamp")
            )
            src = payload.get("src_ip")
            if ts is None or not isinstance(src, str) or not src:
                continue
            if src in LAB_RESOLVERS:
                signals.excluded_resolver += 1
                continue
            dst = payload.get("dest_ip")
            if not isinstance(dst, str) or dst in {"", "0.0.0.0"}:
                dst = None
            alert = payload.get("alert")
            signature = (
                alert.get("signature")
                if isinstance(alert, dict)
                else None
            )
            reason = (
                str(signature) if signature else "suricata_alert"
            )
            key = f"{run.record.run_id}#eve#{index}"
            signals.alerts.append(
                _pseudo_alert(key, ts, src, dst, reason)
            )
            signals.kinds[key] = run.record.kind
    return signals


def _metrics(
    signals: _Signals,
    benign: Sequence[GroundTruthRun],
    attacks: Sequence[GroundTruthRun],
) -> dict:
    if not benign:
        raise ValueError("evaluation needs at least one benign report run")
    return evaluate(
        signals.alerts,
        signals.detections,
        [*benign, *attacks],
        detection_run_kinds=signals.kinds,
    )


def _view(metrics: dict) -> dict:
    recall = metrics["run_recall"]
    fp = metrics["alert_fp_per_day"]
    return {
        "recall": recall["value"],
        "recall_ci": [recall["ci_low"], recall["ci_high"]],
        "fp_per_day": fp["value"],
        "fp_ci": [fp["ci_low"], fp["ci_high"]],
        "mttd_sec": metrics["mttd_seconds"],
        "detected": recall["detected"],
        "runs": recall["total"],
        "fp_alerts": fp["count"],
    }


def _arm_report(signals: _Signals, split: _CorpusSplit) -> dict:
    benign = [run.record for run in split.benign]
    attacks = [run.record for run in split.attacks]
    plain = [run for run in attacks if not _run_is_evasive(run)]
    evasive = [run for run in attacks if _run_is_evasive(run)]

    overall = _metrics(signals, benign, attacks)
    report = _view(overall)
    report.update(
        {
            "alerts": len(signals.alerts),
            "detections": len(signals.detections),
            "attack_unmatched": overall["attack_unmatched_alerts"]["count"],
            "recall_by_variant": overall["recall_by_variant"],
            "detector_fp_per_day": overall["detector_fp_per_day"],
            "excluded_resolver": signals.excluded_resolver,
            "plain": _view(_metrics(signals, benign, plain)),
            "evasive": _view(_metrics(signals, benign, evasive)),
        }
    )
    return report


def _load_metadata(model_dir: Path) -> ModelMetadata:
    return ModelMetadata.model_validate_json(
        (model_dir / "metadata.json").read_text(encoding="utf-8")
    )


def _detection_event(
    detector: str,
    snapshot: FeatureSnapshot,
    *,
    score: float,
    threshold: float,
    is_alert: bool,
    model_name: str,
    model_type: str,
    version: str,
    rarity: Rarity | None,
) -> DetectionEvent:
    rule_id, rule_name = _RULE_INFO[detector]
    return DetectionEvent(
        timestamp=snapshot.window.end,
        rule=RuleInfo(id=rule_id, name=rule_name, version=version),
        model=ModelInfo(
            name=model_name, version=version, type=model_type
        ),
        score=score,
        threshold=threshold,
        is_alert=is_alert,
        top_features=[],
        entity=snapshot.entity,
        window=snapshot.window,
        uids=list(snapshot.context.get("uids", [])),
        snapshot_id=snapshot.snapshot_id,
        rarity=rarity,
    )


def _heuristic_raw(
    detector: str, snapshots: Sequence[FeatureSnapshot]
) -> np.ndarray:
    if detector == "D2":
        values = [
            raw_score(scan_contributions(snapshot.features))
            for snapshot in snapshots
        ]
    elif detector == "D3":
        values = [
            raw_score(brute_contributions(snapshot.features))
            for snapshot in snapshots
        ]
    elif detector == "D5":
        values = [
            beacon_heuristic_score(snapshot.features)
            for snapshot in snapshots
        ]
    elif detector == "D6":
        values = [
            raw_score(lateral_contributions(snapshot.features))
            for snapshot in snapshots
        ]
    else:
        values = [
            raw_score(dns_contributions(snapshot.features))
            for snapshot in snapshots
        ]
    return np.asarray(values, dtype=float)


def _heuristic_calibrators(
    detector: str, model_dir: Path
) -> dict[str | None, BenignCalibrator]:
    """The baseline trainer's guard-filtered heuristic calibrators (R17b)."""

    if detector == "D5":
        return {
            level: BenignCalibrator.load(
                model_dir / f"calibration_{level}_heuristic.npz"
            )
            for level in component_levels(detector)
        }
    if detector == "D7":
        return {
            None: BenignCalibrator.load(
                model_dir / "calibration_heuristic.npz"
            )
        }
    return {
        None: BenignCalibrator.load(model_dir / "calibration.npz")
    }


def _heuristic_events(
    detector: str,
    snapshots: Sequence[FeatureSnapshot],
    calibrator: BenignCalibrator,
    metadata: ModelMetadata,
    budget: float,
) -> list[DetectionEvent]:
    ids = [snapshot.snapshot_id for snapshot in snapshots]
    threshold = calibrator.threshold(budget, components=1)
    guard = event_guard(detector)
    rows = score_rows(
        calibrator,
        calibrator.p_values(_heuristic_raw(detector, snapshots), ids),
        threshold,
        [guard(snapshot.features) for snapshot in snapshots],
    )
    model_name = f"{metadata.model_name}-heuristic"
    return [
        _detection_event(
            detector,
            snapshot,
            score=row.score,
            threshold=threshold,
            is_alert=row.is_alert,
            model_name=model_name,
            model_type="scorecard",
            version=metadata.version,
            rarity=row.rarity,
        )
        for snapshot, row in zip(snapshots, rows)
    ]


def _iforest_events(
    detector: str,
    snapshots: Sequence[FeatureSnapshot],
    forest,
    calibrator: BenignCalibrator,
    metadata: ModelMetadata,
    budget: float,
) -> list[DetectionEvent]:
    features = list(metadata.features)
    matrix = feature_matrix(snapshots, features)
    ids = [snapshot.snapshot_id for snapshot in snapshots]
    threshold = calibrator.threshold(budget, components=COMPONENTS)
    guard = event_guard(detector)
    rows = score_rows(
        calibrator,
        calibrator.p_values(iforest_raw_scores(forest, matrix), ids),
        threshold,
        [guard(snapshot.features) for snapshot in snapshots],
    )
    model_name = f"{metadata.model_name}-iforest"
    return [
        _detection_event(
            detector,
            snapshot,
            score=row.score,
            threshold=threshold,
            is_alert=row.is_alert,
            model_name=model_name,
            model_type="anomaly",
            version=metadata.version,
            rarity=row.rarity,
        )
        for snapshot, row in zip(snapshots, rows)
    ]


def _ablation_rows(
    detector: str,
    model_dir: Path,
    metadata: ModelMetadata,
    run: _Run,
    level: str | None,
) -> list[tuple[FeatureSnapshot, int, str]]:
    snapshots = snapshots_for_run(
        detector, model_dir, run.path, metadata, level=level
    )
    rows: list[tuple[FeatureSnapshot, int, str]] = []
    for snapshot in snapshots:
        label = int(
            run.record.kind == "attack"
            and snapshot.entity.src_ip == run.record.attacker_ip
        )
        group = run.record.variant if label else BENIGN_GROUP
        rows.append((snapshot, label, group))
    return rows


def _train_ablation(
    detector: str,
    metadata: ModelMetadata,
    model_dir: Path,
    split: _CorpusSplit,
    budget: float,
) -> _Ablation:
    features = tuple(
        name
        for name in detector_features(detector)
        if not name.startswith("l0_")
    )
    train_attacks = [
        run
        for run in split.train_attacks
        if detector in run.record.expected_detection
    ]
    if not split.train_benign:
        raise _AblationUnavailable("no benign train-day runs")
    if not train_attacks:
        raise _AblationUnavailable(
            f"no train-day attack runs for {detector}"
        )
    if not split.calibration:
        raise _AblationUnavailable("no calibration-day benign runs")

    supervised: dict[str | None, Any] = {}
    iforest: dict[str | None, Any] = {}
    calibration_supervised: dict[str | None, BenignCalibrator] = {}
    calibration_iforest: dict[str | None, BenignCalibrator] = {}
    thresholds: dict[str | None, float] = {}
    train_runs = sorted(
        [*split.train_benign, *train_attacks],
        key=lambda run: (run.record.start_ts, run.record.run_id),
    )
    guard = calibration_guard(detector)
    calibration_records = [run.record for run in split.calibration]

    for level in component_levels(detector) or (None,):
        matrix_rows: list[list[float]] = []
        labels: list[int] = []
        groups: list[str] = []
        for run in train_runs:
            for snapshot, label, group in _ablation_rows(
                detector, model_dir, metadata, run, level
            ):
                matrix_rows.append(
                    [snapshot.features[name] for name in features]
                )
                labels.append(label)
                groups.append(group)
        label_array = np.asarray(labels, dtype=int)
        if not label_array.any():
            raise _AblationUnavailable(
                f"{detector}: no train-day attack windows for the ablation"
            )
        if not (label_array == 0).any():
            raise _AblationUnavailable(
                f"{detector}: no benign train-day windows for the ablation"
            )
        matrix = np.asarray(matrix_rows, dtype=float)
        dataset = LabDataset(
            matrix=matrix,
            labels=label_array,
            groups=groups,
            feature_names=list(features),
        )
        forest = fit_iforest(matrix[label_array == 0])
        model, _ = train_supervised(dataset)

        calibration_snapshots: list[FeatureSnapshot] = []
        for run in split.calibration:
            calibration_snapshots.extend(
                snapshots_for_run(
                    detector, model_dir, run.path, metadata, level=level
                )
            )
        eligible = [
            snapshot
            for snapshot in calibration_snapshots
            if guard is None or guard(snapshot.features)
        ]
        if not eligible:
            raise _AblationUnavailable(
                f"{detector}: no guard-eligible calibration windows"
            )
        eligible_matrix = feature_matrix(eligible, features)
        try:
            calibrator_supervised, threshold = calibrate_benign(
                supervised_raw_scores(model, eligible_matrix),
                calibration_records,
                f"{detector}-no-layer0-supervised",
                budget,
                components=COMPONENTS,
            )
            calibrator_iforest, _ = calibrate_benign(
                iforest_raw_scores(forest, eligible_matrix),
                calibration_records,
                f"{detector}-no-layer0-iforest",
                budget,
                components=COMPONENTS,
            )
        except InsufficientBenignWindows as exc:
            raise _AblationUnavailable(str(exc)) from exc

        supervised[level] = model
        iforest[level] = forest
        calibration_supervised[level] = calibrator_supervised
        calibration_iforest[level] = calibrator_iforest
        thresholds[level] = threshold

    return _Ablation(
        features=features,
        supervised=supervised,
        iforest=iforest,
        calibration_supervised=calibration_supervised,
        calibration_iforest=calibration_iforest,
        thresholds=thresholds,
    )


def _ablation_events(
    detector: str,
    level: str | None,
    ablation: _Ablation,
    snapshots: Sequence[FeatureSnapshot],
    metadata: ModelMetadata,
) -> list[DetectionEvent]:
    features = list(ablation.features)
    matrix = feature_matrix(snapshots, features)
    ids = [snapshot.snapshot_id for snapshot in snapshots]
    calibrator_supervised = ablation.calibration_supervised[level]
    p_combined, beyond = two_component_p_values(
        calibrator_supervised,
        ablation.calibration_iforest[level],
        supervised_raw_scores(ablation.supervised[level], matrix),
        iforest_raw_scores(ablation.iforest[level], matrix),
        ids,
    )
    threshold = ablation.thresholds[level]
    guard = event_guard(detector)
    rows = score_rows(
        calibrator_supervised,
        p_combined,
        threshold,
        [guard(snapshot.features) for snapshot in snapshots],
        beyond,
    )
    model_name = f"{metadata.model_name}-no-layer0"
    return [
        _detection_event(
            detector,
            snapshot,
            score=row.score,
            threshold=threshold,
            is_alert=row.is_alert,
            model_name=model_name,
            model_type="classification",
            version=metadata.version,
            rarity=row.rarity,
        )
        for snapshot, row in zip(snapshots, rows)
    ]


def _collect(
    signals: _Signals,
    events: Sequence[DetectionEvent],
    run: _Run,
    detector: str,
) -> None:
    kept: list[DetectionEvent] = []
    for event in events:
        if detector == "D7" and event.entity.src_ip in LAB_RESOLVERS:
            signals.excluded_resolver += 1
            continue
        kept.append(event)
    if not kept:
        return
    signals.detections.extend(kept)
    kinds = signals.kinds
    for event in kept:
        kinds[event.snapshot_id] = run.record.kind
    signals.alerts.extend(build_alerts(kept, {}))


def _model_signals(
    models: Path,
    split: _CorpusSplit,
    budget: float,
) -> tuple[dict[str, _Signals], list[dict[str, str]]]:
    dirs = model_dirs_from_root(Path(models))
    signals = {name: _Signals() for name in MODEL_ARMS}
    skipped: list[dict[str, str]] = []
    scored = 0
    ablation_ready = False
    for detector in DETECTOR_ORDER:
        model_key = DETECTOR_MODELS[detector]
        model_dir = dirs.get(model_key)
        if model_dir is None:
            skipped.append(
                {"detector": detector, "reason": "no model directory"}
            )
            continue
        metadata = _load_metadata(model_dir)
        if (
            not has_two_component(model_dir)
            or metadata.scorer != TWO_COMPONENT_SCORER
        ):
            skipped.append(
                {
                    "detector": detector,
                    "reason": "not a two-component lab model",
                }
            )
            continue
        scored += 1
        levels = component_levels(detector) or (None,)
        heuristic = _heuristic_calibrators(detector, model_dir)
        forests = {
            level: (
                joblib.load(model_dir / iforest_filename(level)),
                BenignCalibrator.load(
                    model_dir / calibration_iforest_filename(level)
                ),
            )
            for level in levels
        }
        try:
            ablation = _train_ablation(
                detector, metadata, model_dir, split, budget
            )
        except _AblationUnavailable as exc:
            ablation = None
            skipped.append(
                {
                    "detector": detector,
                    "arm": NO_LAYER0_ARM,
                    "reason": str(exc),
                }
            )
        else:
            ablation_ready = True
        for level in levels:
            for run in split.report:
                snapshots = snapshots_for_run(
                    detector, model_dir, run.path, metadata, level=level
                )
                if not snapshots:
                    continue
                _collect(
                    signals[FULL_ARM],
                    score_two_component(
                        model_dir,
                        snapshots,
                        level=level,
                        budget=budget,
                    ),
                    run,
                    detector,
                )
                forest, calibrator = forests[level]
                _collect(
                    signals[IFOREST_ARM],
                    _iforest_events(
                        detector,
                        snapshots,
                        forest,
                        calibrator,
                        metadata,
                        budget,
                    ),
                    run,
                    detector,
                )
                _collect(
                    signals[HEURISTIC_ARM],
                    _heuristic_events(
                        detector,
                        snapshots,
                        heuristic[level],
                        metadata,
                        budget,
                    ),
                    run,
                    detector,
                )
                if ablation is not None:
                    _collect(
                        signals[NO_LAYER0_ARM],
                        _ablation_events(
                            detector, level, ablation, snapshots, metadata
                        ),
                        run,
                        detector,
                    )
    if not scored:
        raise ValueError(
            f"{models}: no two-component model directory for any of "
            f"{list(DETECTOR_ORDER)}"
        )
    return signals, skipped, ablation_ready


def evaluate_lab(
    corpus: Path,
    models: Path,
    splits: Path,
    *,
    out: Path,
    budget: float = 1.0,
    match_budget: bool = False,
) -> dict:
    """Evaluate the five arms on the report split and write ``out``.

    ``splits`` is the collection variant map; benign report runs are selected
    by the local day window of the report attack runs. ``match_budget``
    re-scores the model arms at the Zeek arm's observed FP/day (``F = 1`` when
    that arm has no false positive, recorded as ``match_budget_zero_fp``).
    """

    requested = float(budget)
    if not np.isfinite(requested) or requested <= 0.0:
        raise ValueError(f"budget must be > 0, got {budget}")

    runs = _load_corpus(Path(corpus))
    variants = _load_variant_splits(Path(splits))
    split = _split_corpus(runs, variants)

    zeek = _zeek_signals(split.report)
    suricata = _suricata_signals(split.report)
    reports = {
        ZEEK_ARM: _arm_report(zeek, split),
        SURICATA_ARM: _arm_report(suricata, split),
    }

    zero_fp = False
    budget_used = requested
    if match_budget:
        observed = float(reports[ZEEK_ARM]["plain"]["fp_per_day"])
        if observed > 0.0:
            budget_used = observed
        else:
            budget_used = 1.0
            zero_fp = True

    signals, skipped, ablation_ready = _model_signals(
        Path(models), split, budget_used
    )
    for name in MODEL_ARMS:
        if name == NO_LAYER0_ARM and not ablation_ready:
            reason = next(
                (
                    entry["reason"]
                    for entry in skipped
                    if entry.get("arm") == NO_LAYER0_ARM
                ),
                "no detector could fit the ablation",
            )
            reports[name] = {"skipped": reason}
            continue
        reports[name] = _arm_report(signals[name], split)

    result = {
        "arms": {name: reports[name] for name in ARM_NAMES},
        "budget_used": budget_used,
        "budget_requested": requested,
        "match_budget": bool(match_budget),
        "match_budget_zero_fp": zero_fp,
        "excluded_resolver": {
            name: reports[name].get("excluded_resolver", 0)
            for name in ARM_NAMES
        },
        "days": {
            "benign": observed_days([run.record for run in split.benign]),
            "attack": observed_days([run.record for run in split.attacks]),
            "benign_days": len(split.report_days),
            "attack_runs": len(split.attacks),
            "benign_runs": len(split.benign),
            "report_dates": [day.isoformat() for day in split.report_days],
            "train_dates": [day.isoformat() for day in split.train_days],
            "ablation_calibration": split.calibration_source,
        },
        "skipped": skipped,
    }

    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return result
