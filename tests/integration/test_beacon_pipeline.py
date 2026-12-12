from __future__ import annotations

from pathlib import Path

import pytest

from ndr.anomaly.report import build_report
from ndr.beacon.score import score_beacon
from ndr.beacon.train import train_beacon
from ndr.contracts import DetectionEvent
from ndr.features.beacon import BEACON_FEATURE_NAMES
from ndr.splits import ordered_split
from ndr.synth.beacon import generate_beacon_corpus

# The synthetic beacon runs are 30 minutes long with four benign families, so
# the stratified split needs two runs per family to put every family in train
# and calibration. F = 50 clears the three-component Bonferroni floor at both
# levels; production training keeps F = 1 on a corpus spanning >= 2 days.
SYNTH_BENIGN_RUNS = 8
SYNTH_FP_BUDGET_PER_DAY = 50.0


def test_beacon_two_levels(tmp_path: Path) -> None:
    corpus = tmp_path / "s"
    generation = generate_beacon_corpus(
        corpus, seed=7, benign_runs=SYNTH_BENIGN_RUNS, attack_runs=6
    )
    assert len(generation) == SYNTH_BENIGN_RUNS + 6
    meta = train_beacon(
        ordered_split(corpus),
        tmp_path / "m",
        seed=7,
        fp_budget_per_day=SYNTH_FP_BUDGET_PER_DAY,
    )

    assert meta.scorer == "heuristic+iforest+novelty"
    assert set(meta.training["levels"]) == {"suspicion", "confirmed"}
    assert meta.threshold == meta.training["levels"]["confirmed"]["threshold"]
    assert meta.training["levels"]["suspicion"]["threshold"] < meta.threshold
    assert (
        meta.calibration["suspicion_heuristic_fp_budget_per_day"]
        == SYNTH_FP_BUDGET_PER_DAY
    )
    assert meta.calibration["confirmed_iforest_fp_budget_per_day"] == (
        SYNTH_FP_BUDGET_PER_DAY
    )
    assert meta.calibration["suspicion_novelty_fp_budget_per_day"] == (
        SYNTH_FP_BUDGET_PER_DAY
    )
    for level in ("suspicion", "confirmed"):
        info = meta.training["levels"][level]
        guard_windows = info["guard_windows"]
        assert guard_windows <= info["calibration_windows"]
        assert meta.calibration[f"{level}_guard_windows"] == guard_windows
        for component in ("heuristic", "iforest", "novelty"):
            assert info[component]["n_benign"] == guard_windows
            assert info[component]["windows_per_day"] == pytest.approx(
                guard_windows / info[component]["days"]
            )

    model_dir = tmp_path / "m"
    for artifact in (
        "iforest.joblib",
        "baseline.json",
        "calibration_suspicion_heuristic.npz",
        "calibration_suspicion_iforest.npz",
        "calibration_confirmed_heuristic.npz",
        "calibration_confirmed_iforest.npz",
        "calibration_suspicion_novelty.npz",
        "calibration_confirmed_novelty.npz",
        "metadata.json",
    ):
        assert (model_dir / artifact).is_file()
    assert not (model_dir / "lgbm.joblib").exists()
    assert not (model_dir / "calibrator.joblib").exists()
    assert not (model_dir / "calibration.npz").exists()

    events = score_beacon(corpus, model_dir, tmp_path / "d5.jsonl")
    assert {e.window.size_sec for e in events} == {900, 3600}
    assert all(e.window.type == "sliding" for e in events)
    assert any(e.is_alert for e in events)
    assert all(e.rarity is not None for e in events)
    assert any(
        feature.shap is not None
        for event in events
        for feature in event.top_features
    )
    # Jittered C2 is caught by the novelty component, so its alerts must
    # explain themselves with the novelty terms (203.0.113.54 is the jitter
    # 35% destination in the synthetic corpus).
    jitter_alerts = [
        event
        for event in events
        if event.is_alert and event.entity.dst_ip == "203.0.113.54"
    ]
    assert jitter_alerts
    assert all(
        any(
            feature.name in {"dst_rarity", "host_pair_novelty_ratio"}
            for feature in event.top_features
        )
        for event in jitter_alerts
    )
    for line in (tmp_path / "d5.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            DetectionEvent.model_validate_json(line)


def test_beacon_pipeline_end_to_end(tmp_path: Path) -> None:
    synthetic = tmp_path / "synth"
    model = tmp_path / "model"
    detections_path = tmp_path / "detections.jsonl"
    report_path = tmp_path / "report.md"

    generate_beacon_corpus(
        synthetic,
        seed=7,
        benign_runs=SYNTH_BENIGN_RUNS,
        attack_runs=6,
    )
    split = ordered_split(synthetic)
    metadata = train_beacon(
        split,
        model,
        seed=7,
        fp_budget_per_day=SYNTH_FP_BUDGET_PER_DAY,
    )

    assert metadata.features == list(BEACON_FEATURE_NAMES)
    assert sorted(metadata.training["calibration_runs"]) == sorted(
        path.name for path in split.calibration
    )
    assert metadata.training["calibration_windows"] > 0

    events = score_beacon(synthetic, model, detections_path)
    assert events
    alerts = [event for event in events if event.is_alert]
    assert alerts

    summary = build_report(
        detections_path,
        synthetic,
        report_path,
        title="D5 beaconing report (synthetic)",
        target_fp_per_day=10.0,
    )
    assert summary["runs"]["beacon-12-attack_beacon_60s_jitter35-jitter35"]["detected"]
    assert summary["attack_recall"] == pytest.approx(1.0)

    report_text = report_path.read_text(encoding="utf-8")
    assert "D5 beaconing report" in report_text
    assert "attack_beacon_60s_jitter35" in report_text
    assert "FP/day" in report_text


def test_beacon_heuristic_only_scorer(tmp_path: Path) -> None:
    corpus = tmp_path / "s"
    generate_beacon_corpus(
        corpus,
        seed=7,
        benign_runs=SYNTH_BENIGN_RUNS,
        attack_runs=6,
    )
    model = tmp_path / "m"
    metadata = train_beacon(
        ordered_split(corpus),
        model,
        seed=7,
        fp_budget_per_day=SYNTH_FP_BUDGET_PER_DAY,
        scorer="heuristic",
    )
    assert metadata.scorer == "heuristic"
    assert metadata.model_name == "beaconing_heuristic"
    assert metadata.training["components"] == 1
    assert metadata.training["allowlist"]["score_multiplier"] == 0.0
    assert "udp/123" in metadata.training["allowlist"]["periodic_services"]
    assert set(metadata.training["levels"]) == {"suspicion", "confirmed"}
    assert not (model / "iforest.joblib").exists()
    for level in ("suspicion", "confirmed"):
        assert (model / f"calibration_{level}_heuristic.npz").is_file()
        assert not (model / f"calibration_{level}_iforest.npz").exists()
        assert not (model / f"calibration_{level}_novelty.npz").exists()

    events = score_beacon(corpus, model, tmp_path / "d5.jsonl")
    alerts = [event for event in events if event.is_alert]
    assert alerts
    heuristic_terms = {
        "ts_skew",
        "ts_madm",
        "ts_conn",
        "ds_skew",
        "ds_madm",
        "ds_smallness",
    }
    for event in alerts:
        assert event.model.type == "classification"
        assert event.model.name == "beaconing_heuristic"
        assert event.top_features
        assert event.top_features[0].name in heuristic_terms
        assert event.rarity is not None
    # The synthetic benign NTP beacon is a periodic-service allowlist match:
    # its windows are still emitted, but the suppression keeps them below the
    # calibrated alert threshold at both levels.
    ntp_events = [
        event
        for event in events
        if event.entity.dst_ip == "203.0.113.123"
    ]
    assert ntp_events
    assert not any(event.is_alert for event in ntp_events)
