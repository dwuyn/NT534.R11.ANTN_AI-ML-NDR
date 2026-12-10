from __future__ import annotations

import pytest

from ndr.risk.engine import load_alerts


def test_prelab_pipeline_end_to_end(prelab_run) -> None:
    workdir = prelab_run.workdir
    summary = prelab_run.summary

    detectors = summary["detectors"]
    for name in ("D2", "D3", "D4", "D6", "D5", "D7"):
        assert name in detectors
        assert detectors[name]["attack_recall"] >= 0.85
        assert detectors[name]["test_fp_per_day"] <= 10.0
        assert detectors[name]["detections"] > 0

    risk = summary["risk"]
    assert risk["fused_alerts"] > 0
    assert risk["reduction"] >= 0.5
    assert risk["mitre_coverage"] == 1.0

    triage = summary["triage"]
    high_critical = [
        alert
        for alert in load_alerts(workdir / "alerts.jsonl")
        if alert.level in {"high", "critical"}
    ]
    assert triage["count"] == len(high_critical)
    assert triage["count"] > 0
    assert triage["schema_valid_rate"] == 1.0
    assert triage["mitre_accuracy"] == 1.0
    assert triage["hallucination_rate"] == 0.0

    assert summary["response"]["allowed"] >= 1

    report = (workdir / "prelab.md").read_text(encoding="utf-8")
    for token in ("D2", "D3", "D4", "D6", "Reduction", "Triage", "Response"):
        assert token in report


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason=(
        "D8 base saturates under conformal scores; restored by Task 9 "
        "rarity-based risk"
    ),
)
def test_prelab_response_denies_an_alert(prelab_run) -> None:
    assert prelab_run.summary["response"]["denied"] >= 1
