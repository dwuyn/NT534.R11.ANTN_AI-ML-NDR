"""Run-level evaluation metrics for the NDR report split (spec §7.2).

The evaluator is pure: it takes contract instances and returns plain dicts.
``report_days`` is the observed duration of the *benign* report runs; false
positives are expressed per benign-observed day.

Matching semantics
------------------
An alert belongs to an attack run when ``entities["src_ip"]`` equals the run's
``attacker_ip``, any ``entities["dst_ip"]`` equals the run's ``victim_ip``, and
``[first_seen, last_seen]`` overlaps ``[start_ts, end_ts]`` (``timestamp``
substitutes for a missing interval). The attacker IP also carries benign
traffic, so an alert from the attacker to another destination, or outside the
run interval, is a false positive. Detections use the same source,
destination and window-overlap semantics on ``DetectionEvent.entity`` and
``DetectionEvent.window``.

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
from collections.abc import Sequence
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


def alert_matches_run(alert: AlertEvent, run: GroundTruthRun) -> bool:
    """Whether ``alert`` is attributable to the attack run ``run``."""

    if run.kind != "attack" or run.attacker_ip is None:
        return False
    if alert.entities.get("src_ip") != run.attacker_ip:
        return False
    dst_ip = alert.entities.get("dst_ip")
    if dst_ip is not None and dst_ip != run.victim_ip:
        return False
    first, last = _alert_interval(alert)
    return first <= run.end_ts and last >= run.start_ts


def _detection_matches_run(detection: DetectionEvent, run: GroundTruthRun) -> bool:
    if run.kind != "attack" or run.attacker_ip is None:
        return False
    entity = detection.entity
    if entity.src_ip != run.attacker_ip:
        return False
    if entity.dst_ip is not None and entity.dst_ip != run.victim_ip:
        return False
    window = detection.window
    return window.start <= run.end_ts and window.end >= run.start_ts


def _runs_by_attacker(runs: Sequence[GroundTruthRun]) -> dict[str, list[GroundTruthRun]]:
    grouped: dict[str, list[GroundTruthRun]] = {}
    for run in runs:
        if run.kind == "attack" and run.attacker_ip is not None:
            grouped.setdefault(run.attacker_ip, []).append(run)
    return grouped


def evaluate(
    alerts: Sequence[AlertEvent],
    detections: Sequence[DetectionEvent],
    runs: Sequence[GroundTruthRun],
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
            if alert_matches_run(alert, run)
        ]
        if not matching:
            continue
        detected += 1
        detected_by_variant[run.variant] += 1
        first_seen = min(_alert_interval(alert)[0] for alert in matching)
        mttds.append(max(0.0, (first_seen - run.start_ts).total_seconds()))

    fp_alerts = 0
    for alert in alerts:
        candidates = runs_by_attacker.get(alert.entities.get("src_ip") or "", ())
        if not any(alert_matches_run(alert, run) for run in candidates):
            fp_alerts += 1

    detector_counts: dict[str, int] = {}
    for detection in detections:
        if not detection.is_alert:
            continue
        rule_id = detection.rule.id
        detector_counts.setdefault(rule_id, 0)
        candidates = runs_by_attacker.get(detection.entity.src_ip, ())
        if not any(_detection_matches_run(detection, run) for run in candidates):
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
        "detector_fp_per_day": {
            rule_id: {"count": count, "value": count / report_days}
            for rule_id, count in sorted(detector_counts.items())
        },
        "mttd_seconds": statistics.median(mttds) if mttds else None,
    }
