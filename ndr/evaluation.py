"""Run-level evaluation metrics for the NDR report split (spec §7.2).

The evaluator is pure: it takes contract instances and returns plain dicts.
``report_days`` is the observed duration of the *benign* report runs; false
positives are expressed per benign-observed day.

Matching semantics
------------------
An alert's seed detections are the ``DetectionEvent`` objects named by its
``evidence["detections"]`` snapshot ids. When those resolve, the alert
belongs to an attack run when at least one seed detection has
``entity.src_ip`` == the run's ``attacker_ip``, ``entity.dst_ip`` empty or
equal to the run's ``victim_ip``, and a window overlapping
``[start_ts, end_ts]``. This uses the detection's full window rather than the
alert's window-end timestamps, so runs shorter than a window are still
matched. Alerts without resolvable seed detections fall back to
``[first_seen, last_seen]`` (``timestamp`` substitutes for a missing
interval) overlapping the run.

The attacker IP also carries benign traffic: an alert from the attacker to a
destination other than the victim that overlaps an attack run's interval is
excluded from the metrics entirely (neither true positive nor false
positive, spec §6.2). An alert from the attacker IP outside every run is a
false positive.

Detections use the same source, destination and window-overlap semantics on
``DetectionEvent.entity`` and ``DetectionEvent.window``.

Output shape of :func:`evaluate`
--------------------------------
.. code-block:: python

    {
        "report_days": float,
        "run_recall": {
            "detected": int,
            "total": int,
            "value": float,
            "ci_low": float,   # Wilson score, 95%
            "ci_high": float,
        },
        "recall_by_variant": {
            variant: {"detected": int, "total": int},
        },
        "alert_fp_per_day": {
            "count": int,
            "value": float,
            "ci_low": float,   # exact Poisson, 95%
            "ci_high": float,
        },
        "detector_fp_per_day": {
            rule_id: {"count": int, "value": float},
        },
        "mttd_seconds": float | None,  # median over detected attack runs
    }

A run with no attack runs yields ``value == 0.0`` and a ``(0.0, 1.0)`` Wilson
interval (no evidence either way). Detector rules that only produced
true-positive alerts appear with ``count == 0``; rules with no ``is_alert``
detection at all are absent.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Mapping, Sequence
from datetime import datetime

from scipy.stats import chi2

from ndr.contracts import AlertEvent, DetectionEvent, GroundTruthRun
from ndr.splits import observed_days

_CONFIDENCE = 0.95


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score interval for a binomial proportion.

    Returns ``(0.0, 1.0)`` when ``n == 0``: no trials carry no information.
    """

    if n < 0 or successes < 0 or successes > n:
        raise ValueError(f"invalid binomial counts: {successes} successes in {n} trials")
    if n == 0:
        return 0.0, 1.0
    proportion = successes / n
    denominator = 1.0 + z * z / n
    center = (proportion + z * z / (2.0 * n)) / denominator
    margin = (
        z
        * math.sqrt(proportion * (1.0 - proportion) / n + z * z / (4.0 * n * n))
        / denominator
    )
    return max(0.0, center - margin), min(1.0, center + margin)


def poisson_rate_interval(count: int, days: float) -> tuple[float, float]:
    """Exact 95% Poisson rate interval for ``count`` events over ``days``.

    Uses equal-tailed chi-square quantiles; the lower bound is 0 when no event
    was observed.
    """

    if count < 0:
        raise ValueError(f"count must be non-negative, got {count}")
    if days <= 0.0:
        raise ValueError(f"days must be positive, got {days}")
    alpha = 1.0 - _CONFIDENCE
    lower = 0.0 if count == 0 else chi2.ppf(alpha / 2.0, 2 * count) / (2.0 * days)
    upper = chi2.ppf(1.0 - alpha / 2.0, 2 * (count + 1)) / (2.0 * days)
    return lower, upper


def _alert_interval(alert: AlertEvent) -> tuple[datetime, datetime]:
    first = alert.first_seen or alert.last_seen or alert.timestamp
    return first, alert.last_seen or first


def _alert_detections(
    alert: AlertEvent,
    detections_by_snapshot: Mapping[str, DetectionEvent] | None,
) -> list[DetectionEvent]:
    if not detections_by_snapshot:
        return []
    ids = alert.evidence.get("detections") or []
    return [
        detections_by_snapshot[snapshot_id]
        for snapshot_id in ids
        if snapshot_id in detections_by_snapshot
    ]


def alert_matches_run(
    alert: AlertEvent,
    run: GroundTruthRun,
    detections_by_snapshot: Mapping[str, DetectionEvent] | None = None,
) -> bool:
    """Whether ``alert`` is attributable to the attack run ``run``.

    Seed detections named in the alert evidence take precedence; an alert
    without resolvable seeds falls back to its own interval.
    """

    if run.kind != "attack" or run.attacker_ip is None:
        return False
    if alert.entities.get("src_ip") != run.attacker_ip:
        return False
    seeds = _alert_detections(alert, detections_by_snapshot)
    if seeds:
        return any(detection_matches_run(detection, run) for detection in seeds)
    dst_ip = alert.entities.get("dst_ip")
    if dst_ip is not None and dst_ip != run.victim_ip:
        return False
    first, last = _alert_interval(alert)
    return first <= run.end_ts and last >= run.start_ts


def detection_matches_run(detection: DetectionEvent, run: GroundTruthRun) -> bool:
    if run.kind != "attack" or run.attacker_ip is None:
        return False
    entity = detection.entity
    if entity.src_ip != run.attacker_ip:
        return False
    if entity.dst_ip is not None and entity.dst_ip != run.victim_ip:
        return False
    window = detection.window
    return window.start <= run.end_ts and window.end >= run.start_ts


def _alert_other_destination_overlaps(
    alert: AlertEvent,
    run: GroundTruthRun,
    detections_by_snapshot: Mapping[str, DetectionEvent] | None,
) -> bool:
    """Attacker alert to a non-victim destination overlapping the run."""

    if run.kind != "attack" or run.attacker_ip is None:
        return False
    if alert.entities.get("src_ip") != run.attacker_ip:
        return False
    dst_ip = alert.entities.get("dst_ip")
    if dst_ip is None or dst_ip == run.victim_ip:
        return False
    seeds = _alert_detections(alert, detections_by_snapshot)
    if seeds:
        return any(
            detection.entity.src_ip == run.attacker_ip
            and detection.window.start <= run.end_ts
            and detection.window.end >= run.start_ts
            for detection in seeds
        )
    first, last = _alert_interval(alert)
    return first <= run.end_ts and last >= run.start_ts


def _alert_match_time(
    alert: AlertEvent,
    run: GroundTruthRun,
    detections_by_snapshot: Mapping[str, DetectionEvent] | None,
) -> datetime:
    seeds = [
        detection
        for detection in _alert_detections(alert, detections_by_snapshot)
        if detection_matches_run(detection, run)
    ]
    if seeds:
        return min(detection.timestamp for detection in seeds)
    return _alert_interval(alert)[0]


def _runs_by_attacker(runs: Sequence[GroundTruthRun]) -> dict[str, list[GroundTruthRun]]:
    grouped: dict[str, list[GroundTruthRun]] = {}
    for run in runs:
        if run.kind == "attack" and run.attacker_ip is not None:
            grouped.setdefault(run.attacker_ip, []).append(run)
    return grouped


def _origin_kinds(alert: AlertEvent, kinds: Mapping[str, str | Sequence[str]]) -> set[str]:
    result: set[str] = set()
    for snapshot_id in alert.evidence.get("detections") or []:
        value = kinds.get(snapshot_id)
        if value is None:
            continue
        if isinstance(value, str):
            result.add(value)
        else:
            result.update(value)
    return result


def evaluate(
    alerts: Sequence[AlertEvent],
    detections: Sequence[DetectionEvent],
    runs: Sequence[GroundTruthRun],
    detection_run_kinds: Mapping[str, str | Sequence[str]] | None = None,
) -> dict:
    """Compute §7.2 metrics over report-split runs; see the module docstring."""

    attack_runs = [run for run in runs if run.kind == "attack"]
    benign_runs = [run for run in runs if run.kind == "benign"]
    if not benign_runs:
        raise ValueError(
            "evaluate needs at least one benign report run to define report_days"
        )
    report_days = observed_days(benign_runs)

    runs_by_attacker = _runs_by_attacker(attack_runs)
    detections_by_snapshot = {
        detection.snapshot_id: detection for detection in detections
    }
    alerts_by_src: dict[str, list[AlertEvent]] = {}
    for alert in alerts:
        src_ip = alert.entities.get("src_ip")
        if src_ip is not None:
            alerts_by_src.setdefault(src_ip, []).append(alert)

    total_by_variant: dict[str, int] = {}
    for run in attack_runs:
        total_by_variant[run.variant] = total_by_variant.get(run.variant, 0) + 1
    detected_by_variant = dict.fromkeys(total_by_variant, 0)

    detected = 0
    mttds: list[float] = []
    for run in attack_runs:
        if run.attacker_ip is None:
            continue
        matching = [
            alert
            for alert in alerts_by_src.get(run.attacker_ip, ())
            if alert_matches_run(alert, run, detections_by_snapshot)
        ]
        if not matching:
            continue
        detected += 1
        detected_by_variant[run.variant] += 1
        first_seen = min(
            _alert_match_time(alert, run, detections_by_snapshot)
            for alert in matching
        )
        mttds.append(max(0.0, (first_seen - run.start_ts).total_seconds()))

    fp_alerts = 0
    attack_unmatched = 0
    for alert in alerts:
        candidates = runs_by_attacker.get(alert.entities.get("src_ip") or "", ())
        if any(
            alert_matches_run(alert, run, detections_by_snapshot)
            for run in candidates
        ):
            continue
        if any(
            _alert_other_destination_overlaps(
                alert, run, detections_by_snapshot
            )
            for run in candidates
        ):
            continue
        if detection_run_kinds is None:
            fp_alerts += 1
            continue
        kinds = _origin_kinds(alert, detection_run_kinds)
        if "benign" in kinds or not kinds:
            fp_alerts += 1
        else:
            # Traffic from another attacker active inside an attack run is
            # not benign FP; report it separately, never over benign days.
            attack_unmatched += 1

    detector_counts: dict[str, int] = {}
    for detection in detections:
        if not detection.is_alert:
            continue
        rule_id = detection.rule.id
        detector_counts.setdefault(rule_id, 0)
        candidates = runs_by_attacker.get(detection.entity.src_ip, ())
        if any(detection_matches_run(detection, run) for run in candidates):
            continue
        if detection_run_kinds is not None:
            kind = detection_run_kinds.get(detection.snapshot_id)
            kinds = {kind} if isinstance(kind, str) else set(kind or ())
            if kinds and "benign" not in kinds:
                continue
        detector_counts[rule_id] += 1

    recall_low, recall_high = wilson_interval(detected, len(attack_runs))
    fp_low, fp_high = poisson_rate_interval(fp_alerts, report_days)

    return {
        "report_days": report_days,
        "run_recall": {
            "detected": detected,
            "total": len(attack_runs),
            "value": detected / len(attack_runs) if attack_runs else 0.0,
            "ci_low": recall_low,
            "ci_high": recall_high,
        },
        "recall_by_variant": {
            variant: {"detected": detected_by_variant[variant], "total": total}
            for variant, total in sorted(total_by_variant.items())
        },
        "alert_fp_per_day": {
            "count": fp_alerts,
            "value": fp_alerts / report_days,
            "ci_low": fp_low,
            "ci_high": fp_high,
        },
        "attack_unmatched_alerts": {"count": attack_unmatched},
        "detector_fp_per_day": {
            rule_id: {"count": count, "value": count / report_days}
            for rule_id, count in sorted(detector_counts.items())
        },
        "mttd_seconds": statistics.median(mttds) if mttds else None,
    }
