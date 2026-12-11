from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone

import pytest

from ndr.contracts import (
    AlertEvent,
    DetectionEvent,
    Entity,
    GroundTruthRun,
    ModelInfo,
    ResponseRecommendation,
    RuleInfo,
    Window,
)
from ndr.evaluation import (
    alert_matches_run,
    evaluate,
    poisson_rate_interval,
    wilson_interval,
)

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
_COUNTER = itertools.count()


def attack_run(
    run_id: str = "attack-00",
    variant: str = "scan",
    start: datetime = T0,
    end: datetime = T0 + timedelta(minutes=10),
    attacker: str | None = "10.77.0.10",
    victim: str | None = "10.77.0.20",
) -> GroundTruthRun:
    return GroundTruthRun(
        run_id=run_id,
        scenario="test",
        kind="attack",
        variant=variant,
        start_ts=start,
        end_ts=end,
        attacker_ip=attacker,
        victim_ip=victim,
        tool="pytest",
    )


def benign_run(run_id: str = "benign-00", days: float = 1.0) -> GroundTruthRun:
    return GroundTruthRun(
        run_id=run_id,
        scenario="test",
        kind="benign",
        variant="browsing",
        start_ts=T0,
        end_ts=T0 + timedelta(days=days),
        tool="pytest",
    )


def make_alert(
    src: str | None = "10.77.0.10",
    dst: str | None = "10.77.0.20",
    first: datetime = T0 + timedelta(seconds=60),
    last: datetime | None = None,
    *,
    timestamp: datetime | None = None,
    with_interval: bool = True,
    evidence: dict | None = None,
) -> AlertEvent:
    entities = {}
    if src is not None:
        entities["src_ip"] = src
    if dst is not None:
        entities["dst_ip"] = dst
    seen_last = last if last is not None else first
    return AlertEvent(
        timestamp=timestamp if timestamp is not None else seen_last,
        first_seen=first if with_interval else None,
        last_seen=seen_last if with_interval else None,
        alert_id=f"alert-{next(_COUNTER):04d}",
        risk=90,
        level="high",
        entities=entities,
        evidence=evidence or {},
        response=ResponseRecommendation(recommended="monitor"),
    )


def make_detection(
    rule: str = "NDR-ML-SCAN-001",
    src: str = "10.77.0.10",
    dst: str | None = "10.77.0.20",
    start: datetime = T0,
    end: datetime = T0 + timedelta(minutes=1),
    is_alert: bool = True,
) -> DetectionEvent:
    index = next(_COUNTER)
    return DetectionEvent(
        timestamp=end,
        rule=RuleInfo(id=rule, name=rule, version="1"),
        model=ModelInfo(name=rule.lower(), version="1", type="classification"),
        score=0.9,
        threshold=0.5,
        is_alert=is_alert,
        top_features=[],
        entity=Entity(src_ip=src, dst_ip=dst),
        window=Window(start=start, end=end, size_sec=60),
        uids=[f"C-{index:04d}"],
        snapshot_id=f"snap-{index:04d}",
    )


def test_wilson_known_value() -> None:
    lo, hi = wilson_interval(8, 10)
    assert lo == pytest.approx(0.490, abs=1e-3)
    assert hi == pytest.approx(0.943, abs=1e-3)


def test_wilson_zero_trials_is_uninformative() -> None:
    assert wilson_interval(0, 0) == (0.0, 1.0)


def test_wilson_rejects_impossible_counts() -> None:
    with pytest.raises(ValueError):
        wilson_interval(3, 2)


def test_poisson_zero_count_upper_bound() -> None:
    lo, hi = poisson_rate_interval(0, days=2.0)
    assert lo == 0.0
    assert hi == pytest.approx(3.689 / 2.0, abs=1e-3)


def test_poisson_nonzero_interval_brackets_observed_rate() -> None:
    lo, hi = poisson_rate_interval(4, days=2.0)
    assert lo == pytest.approx(0.545, abs=1e-3)
    assert hi == pytest.approx(5.121, abs=1e-3)
    assert lo < 4 / 2.0 < hi


def test_attacker_alert_to_other_destination_is_excluded() -> None:
    run = attack_run(attacker="10.77.0.10", victim="10.77.0.20", start=T0, end=T0 + timedelta(minutes=10))
    alert = make_alert(src="10.77.0.10", dst="1.1.1.1", first=T0 + timedelta(seconds=60), last=T0 + timedelta(seconds=120))
    assert not alert_matches_run(alert, run)
    out = evaluate([alert], [], [run, benign_run(days=2.0)])
    assert out["run_recall"]["detected"] == 0
    assert out["alert_fp_per_day"]["count"] == 0
    assert out["alert_fp_per_day"]["value"] == 0.0


def test_alert_outside_run_interval_is_fp() -> None:
    run = attack_run()
    alert = make_alert(first=T0 + timedelta(minutes=11), last=T0 + timedelta(minutes=12))
    assert not alert_matches_run(alert, run)


def test_alert_overlapping_run_start_matches_and_clamps_mttd() -> None:
    run = attack_run()
    alert = make_alert(first=T0 - timedelta(seconds=30), last=T0 + timedelta(seconds=10))
    assert alert_matches_run(alert, run)
    out = evaluate([alert], [], [run, benign_run()])
    assert out["mttd_seconds"] == 0.0


def test_alert_without_destination_matches_by_source_and_time() -> None:
    run = attack_run()
    alert = make_alert(dst=None, first=T0 + timedelta(seconds=60))
    assert alert_matches_run(alert, run)


def test_alert_with_destination_never_matches_run_without_victim() -> None:
    run = attack_run(victim=None)
    alert = make_alert(dst="10.77.0.20")
    assert not alert_matches_run(alert, run)


def test_benign_run_never_matches_alert() -> None:
    run = benign_run()
    alert = make_alert()
    assert not alert_matches_run(alert, run)


def test_alert_timestamp_used_when_interval_missing() -> None:
    run = attack_run()
    alert = make_alert(timestamp=T0 + timedelta(seconds=45), with_interval=False)
    assert alert_matches_run(alert, run)
    out = evaluate([alert], [], [run, benign_run()])
    assert out["run_recall"]["detected"] == 1
    assert out["mttd_seconds"] == 45.0


def test_sliding_duplicates_count_run_once() -> None:
    run = attack_run()
    alerts = [
        make_alert(first=T0 + timedelta(seconds=i * 60)) for i in range(5)
    ]
    out = evaluate(alerts, [], [run, benign_run(days=1.0)])
    assert out["run_recall"]["detected"] == 1
    assert out["run_recall"]["total"] == 1
    assert out["alert_fp_per_day"]["value"] == 0.0


def test_short_run_matched_by_detection_windows() -> None:
    run_start = T0 + timedelta(seconds=600.5)
    run = attack_run(start=run_start, end=run_start + timedelta(seconds=0.016))
    detections = [
        make_detection(
            "NDR-ML-SCAN-001",
            start=T0 + timedelta(seconds=60 * k),
            end=T0 + timedelta(seconds=60 * k + 300),
        )
        for k in range(6, 11)
    ]
    alert = make_alert(
        first=min(d.timestamp for d in detections),
        last=max(d.timestamp for d in detections),
        evidence={"detections": [d.snapshot_id for d in detections]},
    )

    assert not alert_matches_run(alert, run)
    assert alert_matches_run(alert, run, {d.snapshot_id: d for d in detections})

    out = evaluate([alert], detections, [run, benign_run(days=1.0)])
    assert out["run_recall"]["detected"] == 1
    assert out["alert_fp_per_day"]["count"] == 0
    assert out["mttd_seconds"] == pytest.approx(59.5)


def test_alert_fp_per_day_counts_alerts_matching_no_run() -> None:
    run = attack_run()
    alerts = [
        make_alert(first=T0 + timedelta(seconds=60)),  # true positive
        make_alert(dst="1.1.1.1"),  # wrong destination during run: excluded
        make_alert(first=T0 + timedelta(minutes=30)),  # outside run interval
    ]
    out = evaluate(alerts, [], [run, benign_run(days=2.0)])
    assert out["alert_fp_per_day"]["count"] == 1
    assert out["alert_fp_per_day"]["value"] == pytest.approx(0.5)
    assert out["alert_fp_per_day"]["ci_low"] > 0.0


def test_attack_unmatched_alerts_are_not_benign_fp() -> None:
    run = attack_run()
    benign_det = make_detection(src="192.168.1.10", dst="1.2.3.4")
    attack_det = make_detection(src="10.77.0.99", dst="5.6.7.8")
    alerts = [
        make_alert(
            src="192.168.1.10",
            dst="1.2.3.4",
            first=T0 + timedelta(minutes=30),
            evidence={"detections": [benign_det.snapshot_id]},
        ),
        make_alert(
            src="10.77.0.99",
            dst="5.6.7.8",
            first=T0 + timedelta(minutes=5),
            evidence={"detections": [attack_det.snapshot_id]},
        ),
    ]
    out = evaluate(
        alerts,
        [benign_det, attack_det],
        [run, benign_run(days=2.0)],
        detection_run_kinds={
            benign_det.snapshot_id: "benign",
            attack_det.snapshot_id: "attack",
        },
    )

    assert out["alert_fp_per_day"]["count"] == 1
    assert out["alert_fp_per_day"]["value"] == pytest.approx(0.5)
    assert out["attack_unmatched_alerts"]["count"] == 1
    assert out["detector_fp_per_day"]["NDR-ML-SCAN-001"]["count"] == 1


def test_recall_by_variant_and_wilson_ci() -> None:
    runs = [
        attack_run("attack-scan-0", variant="scan"),
        attack_run("attack-scan-1", variant="scan", start=T0 + timedelta(hours=1), end=T0 + timedelta(hours=1, minutes=10)),
        attack_run("attack-brute-0", variant="brute", start=T0 + timedelta(hours=2), end=T0 + timedelta(hours=2, minutes=10)),
    ]
    alerts = [make_alert(first=T0 + timedelta(seconds=30))]
    out = evaluate(alerts, [], runs + [benign_run(days=2.0)])
    assert out["recall_by_variant"]["scan"] == {"detected": 1, "total": 2}
    assert out["recall_by_variant"]["brute"] == {"detected": 0, "total": 1}
    assert out["run_recall"]["detected"] == 1
    assert out["run_recall"]["total"] == 3
    assert out["run_recall"]["value"] == pytest.approx(1 / 3)
    assert out["run_recall"]["ci_low"] == pytest.approx(0.061, abs=1e-3)


def test_mttd_median_over_detected_runs() -> None:
    run_a = attack_run("attack-a", start=T0, end=T0 + timedelta(minutes=10))
    run_b = attack_run("attack-b", start=T0 + timedelta(hours=1), end=T0 + timedelta(hours=1, minutes=10))
    alerts = [
        make_alert(first=T0 + timedelta(seconds=200)),  # later duplicate for run A
        make_alert(first=T0 + timedelta(seconds=100)),  # first for run A
        make_alert(
            first=T0 + timedelta(hours=1) - timedelta(seconds=20),
            last=T0 + timedelta(hours=1) + timedelta(seconds=10),
        ),  # before run B start, clamps to 0
    ]
    out = evaluate(alerts, [], [run_a, run_b, benign_run(days=1.0)])
    assert out["mttd_seconds"] == pytest.approx(50.0)


def test_mttd_none_without_detected_runs() -> None:
    out = evaluate([], [], [attack_run(), benign_run()])
    assert out["run_recall"]["detected"] == 0
    assert out["mttd_seconds"] is None


def test_no_attack_runs_yields_zero_recall_and_alert_fp() -> None:
    alert = make_alert(first=T0 + timedelta(seconds=30))
    out = evaluate([alert], [], [benign_run(days=2.0)])
    assert out["run_recall"] == {
        "detected": 0,
        "total": 0,
        "value": 0.0,
        "ci_low": 0.0,
        "ci_high": 1.0,
    }
    assert out["recall_by_variant"] == {}
    assert out["alert_fp_per_day"]["count"] == 1
    assert out["alert_fp_per_day"]["value"] == 0.5


def test_detector_fp_per_day_by_rule() -> None:
    run = attack_run()
    detections = [
        make_detection("SCAN", start=T0, end=T0 + timedelta(minutes=1)),  # TP
        make_detection("SCAN", src="10.77.0.10", dst="1.1.1.1"),  # FP: wrong dst
        make_detection("BRUTE", start=T0 + timedelta(minutes=30)),  # FP: outside
        make_detection("DNS", start=T0 + timedelta(minutes=2)),  # TP: no FP
        make_detection("QUIET", src="10.0.0.5", is_alert=False),  # ignored
    ]
    out = evaluate([], detections, [run, benign_run(days=2.0)])
    assert out["detector_fp_per_day"]["SCAN"] == {"count": 1, "value": 0.5}
    assert out["detector_fp_per_day"]["BRUTE"] == {"count": 1, "value": 0.5}
    assert out["detector_fp_per_day"]["DNS"] == {"count": 0, "value": 0.0}
    assert "QUIET" not in out["detector_fp_per_day"]


def test_report_days_uses_benign_runs_only() -> None:
    out = evaluate([], [], [attack_run(), benign_run("benign-a", days=0.5), benign_run("benign-b", days=0.25)])
    assert out["report_days"] == pytest.approx(0.75)


def test_evaluate_requires_benign_report_runs() -> None:
    with pytest.raises(ValueError, match="benign"):
        evaluate([], [], [attack_run()])
