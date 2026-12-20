"""Diagnostic replay of the rule-free ML-only contract on the saved split.

This harness is deliberately separate from :mod:`ndr.eval_lab`: it scores only
the versioned ``zeek-ml-v1`` two-component candidates (and their calibrated
``m = 1`` Isolation Forest diagnostic) on the fixed per-detector split, then
compares them with the archived Zeek/Suricata rule arms on exactly the same
runs. No heuristic arm, D8 risk fusion or rule feature is involved.

The saved ``data/lab-v3`` PVE report split was used while selecting the design,
so this replay is a cutover diagnostic, never independent confirmation. The
deployment decision always holds unless independent labelled/target benign
evidence, a PVE↔target benign probe and the volume ablation are actually
available; those inputs do not exist in this offline API, so every detector is
reported as ``hold`` with explicit missing-evidence reasons.
"""

from __future__ import annotations

import json
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ndr.contracts import AlertEvent, DetectionEvent, GroundTruthRun, ModelMetadata
from ndr.eval_lab import (
    SURICATA_ARM,
    ZEEK_ARM,
    _CorpusSplit,
    _Run,
    _Signals,
    _arm_report,
    _suricata_signals,
    _zeek_signals,
)
from ndr.evaluation import (
    _alert_match_time,
    alert_matches_run,
    wilson_interval,
)
from ndr.lab import LAB_RESOLVERS, _sha256_file
from ndr.labgen.day import lab_day
from ndr.runtime import DETECTOR_MODELS, model_dirs_from_root
from ndr.splits import load_splits, observed_days
from ndr.stream.ml_alerts import build_ml_alerts
from ndr.two_component import (
    IFOREST_SCORER,
    TWO_COMPONENT_SCORER,
    component_levels,
    score_two_component,
    snapshots_for_run,
    validate_ml_only,
)

ML_CONTRACT = "zeek-ml-v1"
#: Detector ids in scope for the three-layer design (D4 is intentionally out).
ML_DETECTORS = ("D1", "D2", "D3", "D5", "D6", "D7")
#: Archived rule arms compared on the same report support.
ARCHIVED_RULE_ARM = "archived_rules"

MISSING_EVIDENCE = (
    "target_benign",
    "independent_labeled_report",
    "probe",
    "volume",
)
MISSING_EVIDENCE_REASONS = tuple(f"{name}_missing" for name in MISSING_EVIDENCE)
DIAGNOSTIC_EVIDENCE = {
    "target_benign": (
        "evaluate_ml_only has no target-network benign capture input; "
        "target FP/day and drift are not measured"
    ),
    "independent_labeled_report": (
        "the saved data/lab-v3 PVE report split was used during design; "
        "it is diagnostic only, not an independent confirmed holdout"
    ),
    "probe": (
        "no target-network benign probe input is available for the "
        "PVE-to-target ROC-AUC <= 0.75 check"
    ),
    "volume": (
        "no volume-feature ablation model or report is supplied to this API"
    ),
}

#: Maximum snapshots scored in one call so model/calibrator artifacts are
#: reloaded once per chunk instead of once per run or window.
SCORE_CHUNK_SNAPSHOTS = 5000


def _load_run_dirs(run_dirs: Sequence[Path]) -> list[_Run]:
    runs: list[_Run] = []
    seen: set[str] = set()
    for run_dir in run_dirs:
        manifest = Path(run_dir) / "run.json"
        if not manifest.is_file():
            raise FileNotFoundError(manifest)
        try:
            record = GroundTruthRun.model_validate_json(
                manifest.read_text(encoding="utf-8")
            )
        except Exception as exc:
            raise ValueError(f"{manifest}: {exc}") from exc
        if record.run_id in seen:
            continue
        seen.add(record.run_id)
        runs.append(_Run(record, Path(run_dir)))
    runs.sort(key=lambda run: (run.record.start_ts, run.record.run_id))
    return runs


def _support_split(runs: Sequence[_Run]) -> _CorpusSplit:
    benign = tuple(run for run in runs if run.record.kind == "benign")
    attacks = tuple(run for run in runs if run.record.kind == "attack")
    return _CorpusSplit(
        report=tuple(runs),
        benign=benign,
        attacks=attacks,
        train_benign=(),
        train_attacks=(),
        calibration=(),
        calibration_source="fixed-split",
        report_days=tuple(
            sorted(
                {lab_day(run.record.start_ts.timestamp()) for run in runs}
            )
        ),
        train_days=(),
    )


def _support_summary(runs: Sequence[_Run]) -> dict[str, Any]:
    benign = [run.record for run in runs if run.record.kind == "benign"]
    attacks = [run.record for run in runs if run.record.kind == "attack"]
    return {
        "report_runs": len(runs),
        "benign_runs": len(benign),
        "attack_runs": len(attacks),
        "benign_days": observed_days(benign) if benign else 0.0,
        "attack_days": observed_days(attacks) if attacks else 0.0,
        "benign_run_ids": sorted(record.run_id for record in benign),
        "attack_run_ids": sorted(record.run_id for record in attacks),
    }


def _rule_log_coverage(runs: Sequence[_Run]) -> dict[str, Any]:
    notice = sum(
        1 for run in runs if (run.path / "notice.jsonl").is_file()
    )
    eve = sum(1 for run in runs if (run.path / "eve.jsonl").is_file())
    total = len(runs)
    return {
        "report_runs": total,
        "zeek_notice_runs": notice,
        "suricata_eve_runs": eve,
        "zeek_logs_available_for_all": bool(total) and notice == total,
        "suricata_logs_available_for_all": bool(total) and eve == total,
    }


def _merge_signals(*parts: _Signals) -> _Signals:
    merged = _Signals()
    for part in parts:
        merged.alerts.extend(part.alerts)
        merged.detections.extend(part.detections)
        merged.kinds.update(part.kinds)
        merged.detectors.update(part.detectors)
        merged.excluded_resolver += part.excluded_resolver
    merged.alerts.sort(key=lambda alert: (alert.timestamp, alert.alert_id))
    return merged


def _filter_signals(signals: _Signals, run_ids: set[str]) -> _Signals:
    filtered = _Signals()
    for alert in signals.alerts:
        run_id = alert.alert_id.split("#", 1)[0]
        if run_id not in run_ids:
            continue
        filtered.alerts.append(alert)
        if alert.alert_id in signals.kinds:
            filtered.kinds[alert.alert_id] = signals.kinds[alert.alert_id]
        if alert.alert_id in signals.detectors:
            filtered.detectors[alert.alert_id] = signals.detectors[
                alert.alert_id
            ]
    return filtered


def _ml_signals(
    events: Sequence[DetectionEvent], kinds: Mapping[str, str]
) -> _Signals:
    return _Signals(
        alerts=build_ml_alerts(events),
        detections=list(events),
        kinds=dict(kinds),
    )


def _detected_run_delays(
    signals: _Signals, attacks: Sequence[GroundTruthRun]
) -> dict[str, float]:
    detections_by_snapshot = {
        detection.snapshot_id: detection for detection in signals.detections
    }
    alerts_by_src: dict[str, list[AlertEvent]] = {}
    for alert in signals.alerts:
        src_ip = alert.entities.get("src_ip")
        if src_ip is not None:
            alerts_by_src.setdefault(src_ip, []).append(alert)
    delays: dict[str, float] = {}
    for run in attacks:
        if run.attacker_ip is None:
            continue
        matching = [
            alert
            for alert in alerts_by_src.get(run.attacker_ip, ())
            if alert_matches_run(alert, run, detections_by_snapshot)
        ]
        if not matching:
            continue
        first_seen = min(
            _alert_match_time(alert, run, detections_by_snapshot)
            for alert in matching
        )
        delays[run.run_id] = max(
            0.0, (first_seen - run.start_ts).total_seconds()
        )
    return delays


def _median(values: Sequence[float]) -> float | None:
    return float(statistics.median(values)) if values else None


def _difference(left: float | None, right: float | None) -> float | None:
    if left is None or right is None:
        return None
    return float(left - right)


def _compare_arms(
    name: str,
    model_view: Mapping[str, Any],
    reference_view: Mapping[str, Any],
    model_delays: Mapping[str, float],
    reference_delays: Mapping[str, float],
    attacks: Sequence[GroundTruthRun],
    benign: Sequence[GroundTruthRun],
) -> dict[str, Any]:
    run_ids = sorted(run.run_id for run in attacks)
    model_ids = set(model_delays)
    reference_ids = set(reference_delays)
    both = sorted(model_ids & reference_ids)
    model_only = sorted(model_ids - reference_ids)
    reference_only = sorted(reference_ids - model_ids)
    neither = sorted(set(run_ids) - model_ids - reference_ids)
    union = sorted(model_ids | reference_ids)
    total = len(run_ids)
    rule_missed = total - len(reference_ids & set(run_ids))

    incremental_low, incremental_high = wilson_interval(
        len(model_only), total
    )
    conditional_low, conditional_high = wilson_interval(
        len(model_only), rule_missed
    )

    days = observed_days(benign)
    model_fp = float(model_view["fp_per_day"])
    reference_fp = float(reference_view["fp_per_day"])
    model_fp_ci = list(model_view["fp_ci"])
    reference_fp_ci = list(reference_view["fp_ci"])
    delta_fp = model_fp - reference_fp
    delta_low = float(model_fp_ci[0]) - float(reference_fp_ci[1])
    delta_high = float(model_fp_ci[1]) - float(reference_fp_ci[0])

    model_all = [model_delays[run_id] for run_id in sorted(model_ids)]
    reference_all = [
        reference_delays[run_id] for run_id in sorted(reference_ids)
    ]
    model_both = [model_delays[run_id] for run_id in both]
    reference_both = [reference_delays[run_id] for run_id in both]
    model_only_delays = [model_delays[run_id] for run_id in model_only]
    reference_only_delays = [
        reference_delays[run_id] for run_id in reference_only
    ]
    model_median = _median(model_all)
    reference_median = _median(reference_all)
    model_both_median = _median(model_both)
    reference_both_median = _median(reference_both)

    per_run: dict[str, dict[str, Any]] = {}
    for run_id in run_ids:
        if run_id in model_ids and run_id in reference_ids:
            status = "both"
        elif run_id in model_ids:
            status = "model_only"
        elif run_id in reference_ids:
            status = "reference_only"
        else:
            status = "neither"
        per_run[run_id] = {
            "status": status,
            "model_delay_sec": model_delays.get(run_id),
            "reference_delay_sec": reference_delays.get(run_id),
        }

    return {
        "name": name,
        "support": {
            "attack_runs": total,
            "benign_runs": len(benign),
            "benign_days": days,
            "same_support": True,
        },
        "run_overlap": {
            "attack_runs": total,
            "model_detected": len(model_ids & set(run_ids)),
            "reference_detected": len(reference_ids & set(run_ids)),
            "both": len(both),
            "model_only": len(model_only),
            "reference_only": len(reference_only),
            "neither": len(neither),
            "union": len(union),
            "model_only_runs": model_only,
            "reference_only_runs": reference_only,
            "both_runs": both,
            "neither_runs": neither,
        },
        "incremental_tp": {
            "count": len(model_only),
            "runs": model_only,
            "rate_of_all_attacks": (
                len(model_only) / total if total else None
            ),
            "rate_of_all_attacks_ci": [
                incremental_low,
                incremental_high,
            ],
            "rule_missed_attacks": rule_missed,
            "rate_of_rule_missed": (
                len(model_only) / rule_missed if rule_missed else None
            ),
            "rate_of_rule_missed_ci": [
                conditional_low,
                conditional_high,
            ],
        },
        "benign_fp": {
            "days": days,
            "model_count": int(model_view["fp_alerts"]),
            "reference_count": int(reference_view["fp_alerts"]),
            "model_per_day": model_fp,
            "reference_per_day": reference_fp,
            "delta_per_day": delta_fp,
            "model_ci": model_fp_ci,
            "reference_ci": reference_fp_ci,
            "delta_ci": [delta_low, delta_high],
            "ci_method": (
                "exact 95% Poisson intervals per arm; delta bounds from "
                "the marginal component intervals"
            ),
        },
        "delays": {
            "model_mttd_sec": model_median,
            "reference_mttd_sec": reference_median,
            "model_minus_reference_sec": _difference(
                model_median, reference_median
            ),
            "model_mttd_on_overlap_sec": model_both_median,
            "reference_mttd_on_overlap_sec": reference_both_median,
            "model_minus_reference_on_overlap_sec": _difference(
                model_both_median, reference_both_median
            ),
            "model_only_mttd_sec": _median(model_only_delays),
            "reference_only_mttd_sec": _median(reference_only_delays),
            "samples": {
                "model_detected": len(model_all),
                "reference_detected": len(reference_all),
                "overlap": len(both),
                "model_only": len(model_only_delays),
                "reference_only": len(reference_only_delays),
            },
        },
        "per_run": per_run,
    }


#: Ordered (comparison name, model arm, reference arm) pairs reported both
#: globally and per detector. ``ml_combined_vs_ml_iforest`` shows the
#: supervised component's incremental value over the calibrated m = 1
#: Isolation Forest diagnostic.
COMPARISON_PAIRS = (
    ("ml_combined_vs_zeek_script", "ml_combined", ZEEK_ARM),
    ("ml_combined_vs_suricata", "ml_combined", SURICATA_ARM),
    ("ml_combined_vs_archived_rules", "ml_combined", ARCHIVED_RULE_ARM),
    ("ml_iforest_vs_zeek_script", "ml_iforest", ZEEK_ARM),
    ("ml_iforest_vs_suricata", "ml_iforest", SURICATA_ARM),
    ("ml_iforest_vs_archived_rules", "ml_iforest", ARCHIVED_RULE_ARM),
    ("ml_combined_vs_ml_iforest", "ml_combined", "ml_iforest"),
)


def _comparison_set(
    arms: Mapping[str, Mapping[str, Any]],
    delays: Mapping[str, Mapping[str, float]],
    attacks: Sequence[GroundTruthRun],
    benign: Sequence[GroundTruthRun],
) -> dict[str, Any]:
    return {
        name: _compare_arms(
            name,
            arms[model],
            arms[reference],
            delays[model],
            delays[reference],
            attacks,
            benign,
        )
        for name, model, reference in COMPARISON_PAIRS
    }


@dataclass(frozen=True)
class _DetectorScoring:
    levels: dict[str, int]
    level_alerts: dict[str, dict[str, int]]
    combined_events: tuple[DetectionEvent, ...]
    iforest_events: tuple[DetectionEvent, ...]
    kinds: dict[str, str]
    excluded_resolver: int


def _score_detector(
    detector: str,
    model_dir: Path,
    metadata: ModelMetadata,
    runs: Sequence[_Run],
) -> _DetectorScoring:
    levels = component_levels(detector) or (None,)
    combined_events: list[DetectionEvent] = []
    iforest_events: list[DetectionEvent] = []
    kinds: dict[str, str] = {}
    level_snapshots: dict[str, int] = {}
    level_alerts: dict[str, dict[str, int]] = {}
    excluded_resolver = 0

    # Only alert Detections are retained: downstream evaluate() uses
    # detections solely for is_alert FP counting and for resolving the seed
    # snapshots named in alert evidence. Keeping every candidate window event
    # (potentially 100k+ per detector and arm) would pin memory for nothing.
    for level in levels:
        level_key = str(level)
        chunk: list = []
        chunk_kinds: dict[str, str] = {}
        count = {"combined": 0, "iforest": 0}
        level_alerts[level_key] = count
        seen = 0

        def retain(
            events: Sequence[DetectionEvent], arm: str
        ) -> list[DetectionEvent]:
            kept: list[DetectionEvent] = []
            for event in events:
                if not event.is_alert:
                    continue
                if detector == "D7" and event.entity.src_ip in LAB_RESOLVERS:
                    continue
                kept.append(event)
                kind = chunk_kinds.get(event.snapshot_id)
                if kind is not None:
                    kinds[event.snapshot_id] = kind
                count[arm] += 1
            return kept

        def flush() -> None:
            if not chunk:
                return
            combined = score_two_component(
                model_dir, chunk, level=level, iforest_only=False
            )
            forest = score_two_component(
                model_dir, chunk, level=level, iforest_only=True
            )
            combined_events.extend(retain(combined, "combined"))
            iforest_events.extend(retain(forest, "iforest"))
            chunk.clear()
            chunk_kinds.clear()

        for run in runs:
            snapshots = snapshots_for_run(
                detector,
                model_dir,
                run.path,
                metadata,
                level=level,
            )
            if not snapshots:
                continue
            seen += len(snapshots)
            for snapshot in snapshots:
                if (
                    detector == "D7"
                    and snapshot.entity.src_ip in LAB_RESOLVERS
                ):
                    excluded_resolver += 1
                    continue
                chunk_kinds[snapshot.snapshot_id] = run.record.kind
                chunk.append(snapshot)
            if len(chunk) >= SCORE_CHUNK_SNAPSHOTS:
                flush()
        flush()
        level_snapshots[level_key] = seen

    return _DetectorScoring(
        levels=level_snapshots,
        level_alerts=level_alerts,
        combined_events=tuple(combined_events),
        iforest_events=tuple(iforest_events),
        kinds=kinds,
        excluded_resolver=excluded_resolver,
    )


def _model_problem(
    detector: str,
    metadata: ModelMetadata,
    model_dir: Path,
    splits_sha256: str,
) -> tuple[str, str] | None:
    """Return ``(code, message)`` when a candidate must not be scored."""

    contract = metadata.training.get("ml_contract")
    if contract != ML_CONTRACT:
        if contract is None:
            return (
                "model_contract_missing",
                "model metadata has no training.ml_contract='zeek-ml-v1'; "
                "old PVE/lab models are diagnostic only",
            )
        return (
            "model_contract_mismatch",
            f"model metadata ml_contract is {contract!r}; expected "
            f"{ML_CONTRACT!r}",
        )
    if metadata.feature_set_version != ML_CONTRACT:
        return (
            "model_feature_version_mismatch",
            f"model feature_set_version is {metadata.feature_set_version!r}; "
            f"expected {ML_CONTRACT!r}",
        )
    recorded_split = metadata.training.get("splits_sha256")
    if recorded_split is not None and recorded_split != splits_sha256:
        return (
            "model_split_mismatch",
            f"model metadata splits_sha256 {recorded_split!r} does not match "
            f"the supplied split {splits_sha256!r}",
        )
    recorded_detector = metadata.training.get("detector")
    if recorded_detector is not None and recorded_detector != detector:
        return (
            "model_detector_mismatch",
            f"model metadata detector is {recorded_detector!r}; expected "
            f"{detector!r}",
        )
    if metadata.scorer not in {TWO_COMPONENT_SCORER, IFOREST_SCORER}:
        return (
            "model_scorer_mismatch",
            f"model scorer is {metadata.scorer!r}; expected one of "
            f"{[TWO_COMPONENT_SCORER, IFOREST_SCORER]}",
        )
    try:
        validate_ml_only(model_dir, metadata)
    except (FileNotFoundError, ValueError) as exc:
        return ("model_invalid", str(exc))
    return None


def _decision(
    detector: str,
    *,
    extra_reasons: Sequence[str] = (),
    calibration_source: str | None = None,
) -> dict[str, Any]:
    reasons = [*MISSING_EVIDENCE_REASONS]
    if detector == "D1":
        reasons.insert(0, "corroboration_only")
    reasons.extend(extra_reasons)
    decision: dict[str, Any] = {
        "detector": detector,
        "decision": "hold",
        "certified": False,
        "deploy": False,
        "diagnostic_only": True,
        "missing_evidence": list(MISSING_EVIDENCE),
        "reasons": reasons,
    }
    if calibration_source is not None:
        decision["calibration_source"] = calibration_source
    return decision


def _evidence_report() -> dict[str, Any]:
    return {
        "diagnostic_only": True,
        "independent": False,
        "source": "pve-lab-v3-report-split",
        "pve_report_files": [
            "data/lab-v3/eval/eval.json",
            "data/lab-v3/eval/eval-matched.json",
        ],
        "inputs": {
            name: {
                "status": "missing",
                "reason": DIAGNOSTIC_EVIDENCE[name],
            }
            for name in MISSING_EVIDENCE
        },
    }


def evaluate_ml_only(
    runs_root: Path,
    splits_path: Path,
    models: Path,
    out: Path,
) -> dict:
    """Replay the rule-free ML candidates against archived rules.

    ``splits_path`` is the per-detector ``RunSplit`` manifest used to train
    the candidates; its SHA-256 must match ``models/MANIFEST.json``. Models
    without ``training['ml_contract'] == 'zeek-ml-v1'``, component artifacts
    or matching provenance are reported as unsupported/skipped and never
    scored or certified. Every detector decision is ``hold`` because the
    independent/target/probe/volume evidence inputs are not present.
    """

    runs_root = Path(runs_root)
    splits_path = Path(splits_path)
    models = Path(models)
    out = Path(out)

    manifest_path = models / "MANIFEST.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(manifest_path)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{manifest_path}: invalid JSON: {exc.msg}") from exc
    if not isinstance(manifest, dict):
        raise TypeError(f"{manifest_path}: expected a JSON object")
    splits_sha256 = _sha256_file(splits_path)
    recorded_sha256 = manifest.get("splits_sha256")
    if recorded_sha256 != splits_sha256:
        raise ValueError(
            f"{manifest_path}: splits_sha256 {recorded_sha256!r} does not "
            f"match {splits_sha256} for {splits_path}"
        )
    manifest_models = (
        manifest.get("models")
        if isinstance(manifest.get("models"), dict)
        else {}
    )

    splits = load_splits(splits_path, runs_root)
    if not splits:
        raise ValueError(f"{splits_path}: no detector split entries")

    try:
        model_dirs = model_dirs_from_root(models)
    except FileNotFoundError:
        model_dirs = {}

    # Union of report runs from the fixed split support; archived rules are
    # read once on this shared support and filtered per detector below.
    support_runs: list[_Run] = []
    seen_support: set[str] = set()
    split_runs: dict[str, list[_Run]] = {}
    for detector in sorted(splits):
        if detector not in ML_DETECTORS:
            continue
        detector_runs = _load_run_dirs(splits[detector].report)
        split_runs[detector] = detector_runs
        for run in detector_runs:
            if run.record.run_id in seen_support:
                continue
            seen_support.add(run.record.run_id)
            support_runs.append(run)
    support_runs.sort(
        key=lambda run: (run.record.start_ts, run.record.run_id)
    )
    support = _support_split(support_runs)

    zeek_global = _zeek_signals(support_runs)
    suricata_global = _suricata_signals(support_runs)
    rules_global = _merge_signals(zeek_global, suricata_global)
    global_views: dict[str, Any] = {}
    global_delays: dict[str, dict[str, float]] = {}
    if support.benign:
        global_views = {
            ZEEK_ARM: _arm_report(zeek_global, support),
            SURICATA_ARM: _arm_report(suricata_global, support),
            ARCHIVED_RULE_ARM: _arm_report(rules_global, support),
        }
        global_attack_records = [
            run.record for run in support.attacks
        ]
        global_delays = {
            ZEEK_ARM: _detected_run_delays(
                zeek_global, global_attack_records
            ),
            SURICATA_ARM: _detected_run_delays(
                suricata_global, global_attack_records
            ),
            ARCHIVED_RULE_ARM: _detected_run_delays(
                rules_global, global_attack_records
            ),
        }

    detectors: dict[str, dict[str, Any]] = {}
    decisions: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    evaluated_detectors: list[str] = []
    combined_all_events: list[DetectionEvent] = []
    iforest_all_events: list[DetectionEvent] = []
    combined_all_kinds: dict[str, str] = {}
    iforest_all_kinds: dict[str, str] = {}
    combined_excluded_resolver = 0
    iforest_excluded_resolver = 0

    for detector in ML_DETECTORS:
        if detector == "D1":
            entry: dict[str, Any] = {
                "status": "unsupported",
                "reason": (
                    "D1 is corroboration-only (Isolation Forest evidence), "
                    "not an independent incident detector in zeek-ml-v1"
                ),
                "corroboration_only": True,
            }
            if "D1" in splits:
                entry["coverage"] = {
                    "in_split": True,
                    "train_runs": len(splits["D1"].train),
                    "calibration_runs": len(splits["D1"].calibration),
                    "report_runs": len(splits["D1"].report),
                }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector, extra_reasons=["not_independent_detector"]
            )
            skipped.append(
                {"detector": detector, "status": "unsupported",
                 "reason": str(entry["reason"])}
            )
            continue
        if detector not in splits:
            entry = {
                "status": "unsupported",
                "reason": "detector not present in split manifest",
            }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector, extra_reasons=["split_missing"]
            )
            skipped.append(
                {"detector": detector, "status": "unsupported",
                 "reason": str(entry["reason"])}
            )
            continue
        model_key = DETECTOR_MODELS[detector]
        model_dir = model_dirs.get(model_key)
        split_entry = splits[detector]
        coverage = {
            "in_split": True,
            "train_runs": len(split_entry.train),
            "calibration_runs": len(split_entry.calibration),
            "report_runs": len(split_entry.report),
        }
        if model_dir is None:
            reason = "model directory missing"
            manifest_entry = manifest_models.get(model_key)
            if isinstance(manifest_entry, dict) and manifest_entry.get(
                "reason"
            ):
                reason = str(manifest_entry["reason"])
            entry = {
                "status": "skipped",
                "model": model_key,
                "reason": reason,
                "coverage": coverage,
            }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector, extra_reasons=["model_unavailable"]
            )
            skipped.append(
                {"detector": detector, "status": "skipped", "reason": reason}
            )
            continue
        metadata_path = model_dir / "metadata.json"
        if not metadata_path.is_file():
            reason = f"{metadata_path}: missing model metadata"
            entry = {
                "status": "skipped",
                "model": model_key,
                "reason": reason,
                "coverage": coverage,
            }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector, extra_reasons=["model_unavailable"]
            )
            skipped.append(
                {"detector": detector, "status": "skipped", "reason": reason}
            )
            continue
        metadata = ModelMetadata.model_validate_json(
            metadata_path.read_text(encoding="utf-8")
        )
        manifest_entry = manifest_models.get(model_key)
        if (
            isinstance(manifest_entry, dict)
            and manifest_entry.get("detector") is not None
            and manifest_entry.get("detector") != detector
        ):
            raise ValueError(
                f"{manifest_path}: model {model_key} records detector "
                f"{manifest_entry.get('detector')!r}, expected {detector!r}"
            )
        model_issue = _model_problem(
            detector, metadata, model_dir, splits_sha256
        )
        if model_issue is not None:
            code, message = model_issue
            entry = {
                "status": "unsupported",
                "model": model_key,
                "reason": message,
                "reason_code": code,
                "coverage": coverage,
                "calibration_source": metadata.calibration_source,
            }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector,
                extra_reasons=[code],
                calibration_source=metadata.calibration_source,
            )
            skipped.append(
                {"detector": detector, "status": "unsupported",
                 "reason": message}
            )
            continue

        detector_runs = split_runs.get(detector)
        if detector_runs is None:
            detector_runs = _load_run_dirs(split_entry.report)
        if not detector_runs:
            reason = "report split has no runs"
            entry = {
                "status": "skipped",
                "model": model_key,
                "reason": reason,
                "coverage": coverage,
            }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector, extra_reasons=["report_missing"]
            )
            skipped.append(
                {"detector": detector, "status": "skipped", "reason": reason}
            )
            continue
        if not any(run.record.kind == "benign" for run in detector_runs):
            reason = "report split has no benign runs"
            entry = {
                "status": "skipped",
                "model": model_key,
                "reason": reason,
                "coverage": coverage,
            }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector, extra_reasons=["benign_report_missing"]
            )
            skipped.append(
                {"detector": detector, "status": "skipped", "reason": reason}
            )
            continue
        scoring = _score_detector(detector, model_dir, metadata, detector_runs)
        if not any(count > 0 for count in scoring.levels.values()):
            reason = "no report windows were produced for the detector"
            entry = {
                "status": "skipped",
                "model": model_key,
                "reason": reason,
                "coverage": coverage,
                "levels": scoring.levels,
            }
            detectors[detector] = entry
            decisions[detector] = _decision(
                detector, extra_reasons=["no_windows"]
            )
            skipped.append(
                {"detector": detector, "status": "skipped", "reason": reason}
            )
            continue

        detector_support = _support_split(detector_runs)
        detector_attacks = [run.record for run in detector_support.attacks]
        detector_benign = [run.record for run in detector_support.benign]
        detector_run_ids = {run.record.run_id for run in detector_runs}
        combined_signals = _ml_signals(
            scoring.combined_events, scoring.kinds
        )
        iforest_signals = _ml_signals(
            scoring.iforest_events, scoring.kinds
        )
        combined_signals.excluded_resolver = scoring.excluded_resolver
        iforest_signals.excluded_resolver = scoring.excluded_resolver
        zeek_detector = _filter_signals(zeek_global, detector_run_ids)
        suricata_detector = _filter_signals(
            suricata_global, detector_run_ids
        )
        rules_detector = _merge_signals(zeek_detector, suricata_detector)

        arms = {
            "ml_combined": _arm_report(combined_signals, detector_support),
            "ml_iforest": _arm_report(iforest_signals, detector_support),
            ZEEK_ARM: _arm_report(zeek_detector, detector_support),
            SURICATA_ARM: _arm_report(suricata_detector, detector_support),
            ARCHIVED_RULE_ARM: _arm_report(rules_detector, detector_support),
        }
        combined_delays = _detected_run_delays(
            combined_signals, detector_attacks
        )
        iforest_delays = _detected_run_delays(
            iforest_signals, detector_attacks
        )
        zeek_delays = _detected_run_delays(
            zeek_detector, detector_attacks
        )
        suricata_delays = _detected_run_delays(
            suricata_detector, detector_attacks
        )
        rules_delays = _detected_run_delays(
            rules_detector, detector_attacks
        )
        detector_delays = {
            "ml_combined": combined_delays,
            "ml_iforest": iforest_delays,
            ZEEK_ARM: zeek_delays,
            SURICATA_ARM: suricata_delays,
            ARCHIVED_RULE_ARM: rules_delays,
        }
        comparisons = _comparison_set(
            arms, detector_delays, detector_attacks, detector_benign
        )
        detectors[detector] = {
            "status": "evaluated",
            "model": model_key,
            "calibration_source": metadata.calibration_source,
            "levels": scoring.levels,
            "level_alerts": scoring.level_alerts,
            "coverage": coverage,
            "support": _support_summary(detector_runs),
            "rule_log_coverage": _rule_log_coverage(detector_runs),
            "arms": arms,
            "comparisons": comparisons,
            "decision": _decision(
                detector,
                calibration_source=metadata.calibration_source,
            ),
        }
        decisions[detector] = detectors[detector]["decision"]
        evaluated_detectors.append(detector)

        combined_all_events.extend(scoring.combined_events)
        iforest_all_events.extend(scoring.iforest_events)
        combined_all_kinds.update(scoring.kinds)
        iforest_all_kinds.update(scoring.kinds)
        combined_excluded_resolver += scoring.excluded_resolver
        iforest_excluded_resolver += scoring.excluded_resolver

    combined_global = _ml_signals(combined_all_events, combined_all_kinds)
    iforest_global = _ml_signals(iforest_all_events, iforest_all_kinds)
    combined_global.excluded_resolver = combined_excluded_resolver
    iforest_global.excluded_resolver = iforest_excluded_resolver
    global_arms: dict[str, Any] = {}
    global_comparisons: dict[str, Any] = {}
    if evaluated_detectors:
        global_attack_records = [
            run.record for run in support.attacks
        ]
        global_benign_records = [
            run.record for run in support.benign
        ]
        combined_delays = _detected_run_delays(
            combined_global, global_attack_records
        )
        iforest_delays = _detected_run_delays(
            iforest_global, global_attack_records
        )
        global_arms = {
            "ml_combined": _arm_report(combined_global, support),
            "ml_iforest": _arm_report(iforest_global, support),
            **global_views,
        }
        global_delays["ml_combined"] = combined_delays
        global_delays["ml_iforest"] = iforest_delays
        global_comparisons = _comparison_set(
            global_arms,
            global_delays,
            global_attack_records,
            global_benign_records,
        )

    # Ensure every in-scope detector has an explicit deterministic decision.
    for detector in ML_DETECTORS:
        if detector not in decisions:
            decisions[detector] = _decision(detector)

    support_summary = _support_summary(support_runs)
    benign_records = [
        run.record for run in support_runs if run.record.kind == "benign"
    ]
    attack_records = [
        run.record for run in support_runs if run.record.kind == "attack"
    ]
    days = {
        "benign": observed_days(benign_records) if benign_records else 0.0,
        "attack": observed_days(attack_records) if attack_records else 0.0,
        "benign_runs": len(benign_records),
        "attack_runs": len(attack_records),
    }

    unsupported = [
        entry
        for entry in skipped
        if entry["status"] == "unsupported"
    ]
    result: dict[str, Any] = {
        "schema_version": "1.0",
        "diagnostic_only": True,
        "independent": False,
        "ml_contract": ML_CONTRACT,
        "provenance": {
            "runs_root": str(runs_root),
            "splits_path": str(splits_path),
            "splits_sha256": splits_sha256,
            "models_path": str(models),
            "manifest_path": str(manifest_path),
            "manifest_splits_sha256": recorded_sha256,
            "manifest_commit": manifest.get("commit"),
            "manifest_matches_split": True,
        },
        "evidence": _evidence_report(),
        "days": days,
        "support": support_summary,
        "rule_log_coverage": _rule_log_coverage(support_runs),
        "arms": global_arms,
        "comparisons": global_comparisons,
        "detectors": detectors,
        "coverage": {
            "scope": list(ML_DETECTORS),
            "evaluated": evaluated_detectors,
            "skipped": skipped,
            "unsupported": unsupported,
        },
        "skipped": skipped,
        "excluded_resolver": {
            "ml_combined": combined_global.excluded_resolver,
            "ml_iforest": iforest_global.excluded_resolver,
            "zeek_script": zeek_global.excluded_resolver,
            "suricata": suricata_global.excluded_resolver,
            "archived_rules": rules_global.excluded_resolver,
        },
        "decision": {
            "overall": "hold",
            "certified": False,
            "deploy": False,
            "diagnostic_only": True,
            "missing_evidence": list(MISSING_EVIDENCE),
            "reasons": list(MISSING_EVIDENCE_REASONS),
        },
        "decisions": decisions,
    }

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(result, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return result
