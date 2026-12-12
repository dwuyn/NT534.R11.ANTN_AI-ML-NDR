"""Five-arm evaluation of the lab-v3 report split (spec §7.1).

The harness compares the teammate's Zeek notices and Suricata alerts with the
heuristic baseline, the Isolation Forest component alone and the full
supervised+forest model on the same report runs. The split file is the
variant→``train|report`` map written for collection; attack runs follow that
map, while benign runs belong to a window only when their lab-local (+07)
collection day (``lab_day``) matches a train or report attack day (days 3–5
are the held-out calibration days).

Every arm produces ``AlertEvent``s and is scored through the same
:func:`ndr.evaluation.evaluate` contract, so recall (Wilson), FP/day (Poisson)
and MTTD come from one implementation. ``match_budget`` re-scores each model
detector-level at the Zeek arm's FP/day for the notices of that detector (or
``F = 1`` when that detector's Zeek arm has no false positive, and for D6,
which has no lab notice policy). A matched detector rate is split evenly
across its scored levels (R50), so ``budget_used`` is the per-level mapping
when ``match_budget`` is set.

The heuristic arm never goes through a model dir: the two-component models
refuse the legacy scorers (R32), so their snapshots are scored directly with
:mod:`ndr.features.heuristics` and the guard-filtered calibrators the baseline
trainer stored beside the components (R17b, R44).
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping, Sequence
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
from ndr.features.layer0 import notice_slug
from ndr.lab import (
    LAB_RESOLVERS,
    LabTrainingRefused,
    TwoComponentFit,
    _fit_two_component,
)
from ndr.labgen.day import lab_day
from ndr.risk.engine import build_alerts
from ndr.runtime import DETECTOR_MODELS, model_dirs_from_root
from ndr.splits import RunSplit, observed_days
from ndr.two_component import (
    COMPONENTS,
    TWO_COMPONENT_SCORER,
    calibration_iforest_filename,
    component_levels,
    detector_features,
    event_guard,
    feature_matrix,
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

#: Zeek notice slug to the detector whose arm it represents. D6 has no lab
#: notice policy, so its matched budget falls back to F = 1 and is recorded.
NOTICE_DETECTORS = {
    "port_scan": "D2",
    "ssh_bruteforce": "D3",
    "ftp_bruteforce": "D3",
    "c2_beacon": "D5",
    "dns_tunneling": "D7",
}


#: Notice slugs that are D7's resolver evidence; only these are dropped when
#: their source is the lab resolver (R59).
RESOLVER_DNS_SLUGS = frozenset({"dns_tunneling", "intel"})


def _level_key(detector: str, level: str | None) -> str:
    return detector if level is None else f"{detector}:{level}"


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
    detectors: dict[str, str | None] = field(default_factory=dict)
    training: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    excluded_resolver: int = 0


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
    """Lab-local (+07) collection day of a run (R63)."""

    return lab_day(run.start_ts.timestamp())


def _run_is_evasive(run: GroundTruthRun) -> bool:
    for part in run.notes.replace(";", " ").split():
        key, separator, value = part.partition("=")
        if not separator or key.strip().lower() != "evasive":
            continue
        flag = value.strip().lower()
        if flag in {"true", "1", "yes"}:
            return True
        if flag in {"false", "0", "no"}:
            return False
        raise ValueError(
            f"{run.run_id}: invalid evasive flag {value!r}"
        )
    raise ValueError(
        f"{run.run_id}: attack run has no evasive=true|false note"
    )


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
    overlap = report_days & train_days
    if overlap:
        raise ValueError(
            "report and train attack runs share day(s) "
            + ", ".join(sorted(day.isoformat() for day in overlap))
        )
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
    calibration_source = "held-out" if calibration else "none"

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
            slug = notice_slug(note)
            if src in LAB_RESOLVERS and slug in RESOLVER_DNS_SLUGS:
                signals.excluded_resolver += 1
                continue
            key = f"{run.record.run_id}#zeek#{index}"
            signals.alerts.append(
                _pseudo_alert(key, ts, src, _peer(payload), note)
            )
            signals.kinds[key] = run.record.kind
            signals.detectors[key] = NOTICE_DETECTORS.get(slug)
    return signals


def _suricata_dns_alert(payload: dict[str, Any]) -> bool:
    """Whether a Suricata alert represents D7 DNS traffic.

    R59 limits the resolver-source drop to D7-mapped alerts; an inventory scan
    alert from the resolver therefore stays in the scan arm.
    """

    for key in ("src_port", "dest_port"):
        value = payload.get(key)
        if value == 53 or value == "53":
            return True
    alert = payload.get("alert")
    if isinstance(alert, dict):
        text = " ".join(
            str(alert.get(key, "")) for key in ("signature", "category")
        ).lower()
        if "dns" in text or "tunnel" in text:
            return True
    return False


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
            if src in LAB_RESOLVERS and _suricata_dns_alert(payload):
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


def _fp_per_day_by_detector(
    signals: _Signals, split: _CorpusSplit
) -> tuple[dict[str, float], float]:
    """Zeek FP/day split by the detector each notice slug represents.

    Alerts whose notice has no lab detector mapping are returned separately so
    the aggregate rate stays reconcilable with the per-detector budgets.
    """

    benign = [run.record for run in split.benign]
    attacks = [run.record for run in split.attacks]
    runs = [*benign, *attacks]
    rates = {detector: 0.0 for detector in DETECTOR_ORDER}
    for detector in DETECTOR_ORDER:
        alerts = [
            alert
            for alert in signals.alerts
            if signals.detectors.get(alert.alert_id) == detector
        ]
        if not alerts:
            continue
        metrics = evaluate(
            alerts,
            [],
            runs,
            detection_run_kinds=signals.kinds,
        )
        rates[detector] = metrics["alert_fp_per_day"]["value"]
    unmapped = [
        alert
        for alert in signals.alerts
        if signals.detectors.get(alert.alert_id) is None
    ]
    unmapped_rate = (
        evaluate(unmapped, [], runs, detection_run_kinds=signals.kinds)[
            "alert_fp_per_day"
        ]["value"]
        if unmapped
        else 0.0
    )
    return rates, unmapped_rate


def _view(metrics: dict) -> dict:
    recall = metrics["run_recall"]
    fp = metrics["alert_fp_per_day"]
    return {
        "recall": recall["value"] if recall["total"] else None,
        "recall_ci": [recall["ci_low"], recall["ci_high"]],
        "fp_per_day": fp["value"],
        "fp_ci": [fp["ci_low"], fp["ci_high"]],
        "mttd_sec": metrics["mttd_seconds"],
        "detected": recall["detected"],
        "runs": recall["total"],
        "fp_alerts": fp["count"],
    }


def _arm_report(
    signals: _Signals,
    split: _CorpusSplit,
    *,
    budgets: Mapping[str, float] | None = None,
) -> dict:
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
    if budgets is not None:
        report["budgets"] = dict(budgets)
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
    guard = event_guard(
        detector, min_events=metadata.training.get("min_events")
    )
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
    guard = event_guard(
        detector, min_events=metadata.training.get("min_events")
    )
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


def _metadata_run_ids(
    metadata: ModelMetadata,
    key: str,
    run_index: Mapping[str, _Run],
) -> list[str]:
    raw = metadata.training.get(key)
    if (
        not isinstance(raw, list)
        or not raw
        or not all(isinstance(value, str) and value for value in raw)
    ):
        raise _AblationUnavailable(
            f"full model metadata has no {key} run IDs"
        )
    missing = [value for value in raw if value not in run_index]
    if missing:
        raise _AblationUnavailable(
            "full model {} run(s) missing from the corpus: {}".format(
                key, ", ".join(sorted(missing))
            )
        )
    return list(raw)


def _train_ablation(
    detector: str,
    metadata: ModelMetadata,
    model_dir: Path,
    run_index: Mapping[str, _Run],
    budget: float,
) -> TwoComponentFit:
    """Fit the full pair through the trainer with ``l0_*`` removed.

    The training and calibration runs are the full model's own recorded run
    IDs resolved against the corpus; the only difference from ``full`` is the
    feature-name list, so the ablation isolates the layer-0 contribution.
    """

    features = tuple(
        name
        for name in detector_features(detector)
        if not name.startswith("l0_")
    )
    benign_ids = _metadata_run_ids(metadata, "runs", run_index)
    attack_ids = _metadata_run_ids(metadata, "attack_runs", run_index)
    calibration_ids = _metadata_run_ids(
        metadata, "calibration_runs", run_index
    )
    train_ids = list(dict.fromkeys([*benign_ids, *attack_ids]))
    run_split = RunSplit(
        train=[run_index[run_id].path for run_id in train_ids],
        calibration=[
            run_index[run_id].path for run_id in calibration_ids
        ],
        report=[],
    )
    try:
        return _fit_two_component(
            detector,
            run_split,
            model_dir,
            int(metadata.training.get("seed", 42)),
            budget,
            features=features,
            baseline_dir=model_dir,
            persist=False,
        )
    except (InsufficientBenignWindows, LabTrainingRefused) as exc:
        raise _AblationUnavailable(str(exc)) from exc


def _ablation_events(
    detector: str,
    level: str | None,
    ablation: TwoComponentFit,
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
    level_budgets: Mapping[str, float],
    run_index: Mapping[str, _Run],
) -> tuple[
    dict[str, _Signals],
    list[dict[str, str]],
    bool,
    dict[str, float],
]:
    dirs = model_dirs_from_root(Path(models))
    signals = {name: _Signals() for name in MODEL_ARMS}
    skipped: list[dict[str, str]] = []
    scored = 0
    ablation_ready = False
    applied: dict[str, float] = {}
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
        budget_by_level = {
            level: float(level_budgets[_level_key(detector, level)])
            for level in levels
        }
        for level in levels:
            applied[_level_key(detector, level)] = budget_by_level[level]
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
        ablation_budget = budget_by_level[levels[0]]
        try:
            ablation = _train_ablation(
                detector,
                metadata,
                model_dir,
                run_index,
                ablation_budget,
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
            signals[NO_LAYER0_ARM].training[detector] = {
                "runs": list(ablation.metadata.training.get("runs", [])),
                "attack_runs": list(
                    ablation.metadata.training.get("attack_runs", [])
                ),
                "calibration_runs": list(
                    ablation.metadata.training.get("calibration_runs", [])
                ),
            }
        for level in levels:
            budget = budget_by_level[level]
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
    return signals, skipped, ablation_ready, applied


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
    by the lab-local (+07) collection days of the report attack runs.
    ``match_budget`` gives
    each detector-level the Zeek arm's FP/day for that detector's notices
    (``F = 1`` for a detector whose Zeek arm has no false positive, and for
    D6, which has no lab notice policy); the fallbacks are recorded in
    ``match_budget_detectors``.
    """

    requested = float(budget)
    if not np.isfinite(requested) or requested <= 0.0:
        raise ValueError(f"budget must be > 0, got {budget}")

    runs = _load_corpus(Path(corpus))
    run_index = {run.record.run_id: run for run in runs}
    variants = _load_variant_splits(Path(splits))
    split = _split_corpus(runs, variants)

    zeek = _zeek_signals(split.report)
    suricata = _suricata_signals(split.report)
    reports = {
        ZEEK_ARM: _arm_report(zeek, split),
        SURICATA_ARM: _arm_report(suricata, split),
    }

    zeek_rates, zeek_unmapped = _fp_per_day_by_detector(zeek, split)
    observed = float(reports[ZEEK_ARM]["plain"]["fp_per_day"])
    detector_budgets = {
        detector: requested for detector in DETECTOR_ORDER
    }
    budget_details: dict[str, dict[str, Any]] = {
        detector: {"budget": requested, "source": "requested"}
        for detector in DETECTOR_ORDER
    }
    if match_budget:
        notice_detectors = set(NOTICE_DETECTORS.values())
        for detector in DETECTOR_ORDER:
            if detector not in notice_detectors:
                detector_budgets[detector] = 1.0
                budget_details[detector] = {
                    "zeek_fp_per_day": None,
                    "budget": 1.0,
                    "source": "no_zeek_arm",
                }
                continue
            rate = float(zeek_rates[detector])
            if rate > 0.0:
                detector_budgets[detector] = rate
                budget_details[detector] = {
                    "zeek_fp_per_day": rate,
                    "budget": rate,
                    "source": "zeek",
                }
            else:
                detector_budgets[detector] = 1.0
                budget_details[detector] = {
                    "zeek_fp_per_day": 0.0,
                    "budget": 1.0,
                    "source": "zero_fp",
                }

    # R50: a matched detector's observed Zeek rate is split evenly across its
    # scored levels so D5's two levels together allow exactly the D5 Zeek
    # rate. Zero-FP / no-Zeek-arm fallbacks stay F=1 on every level (they are
    # floors, not matched rates), and a plain run keeps the requested F.
    level_budgets: dict[str, float] = {}
    budget_applied: dict[str, float] = {}
    for detector in DETECTOR_ORDER:
        levels = component_levels(detector) or (None,)
        total = float(detector_budgets[detector])
        split_levels = (
            match_budget
            and len(levels) > 1
            and budget_details[detector].get("source") == "zeek"
        )
        per_level = total / len(levels) if split_levels else total
        for level in levels:
            level_budgets[_level_key(detector, level)] = per_level
        budget_applied[detector] = sum(
            level_budgets[_level_key(detector, level)] for level in levels
        )

    signals, skipped, ablation_ready, applied = _model_signals(
        Path(models), split, level_budgets, run_index
    )
    scored_detector_budgets: dict[str, float] = {}
    for detector in DETECTOR_ORDER:
        levels = component_levels(detector) or (None,)
        keys = [_level_key(detector, level) for level in levels]
        if any(key in applied for key in keys):
            scored_detector_budgets[detector] = sum(
                applied[key] for key in keys if key in applied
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
        reports[name] = _arm_report(
            signals[name], split, budgets=scored_detector_budgets
        )

    result = {
        "arms": {name: reports[name] for name in ARM_NAMES},
        "budget_used": dict(level_budgets) if match_budget else requested,
        "budget_requested": requested,
        "budget_applied": budget_applied,
        "budget_applied_per_level": level_budgets,
        "budget_applied_scored": scored_detector_budgets,
        "budget_applied_scored_per_level": dict(applied),
        "zeek_fp_aggregate": observed,
        "zeek_fp_per_detector": zeek_rates,
        "zeek_fp_unmapped": zeek_unmapped,
        "match_budget": bool(match_budget),
        "match_budget_zero_fp": bool(match_budget and observed == 0.0),
        "match_budget_detectors": budget_details,
        "ablation_training": dict(signals[NO_LAYER0_ARM].training),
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
