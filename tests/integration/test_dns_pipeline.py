from __future__ import annotations

from pathlib import Path

import joblib
import pytest

from ndr.anomaly.report import build_report
from ndr.anomaly.train import discover_runs
from ndr.contracts import DetectionEvent
from ndr.dns.score import score_dns
from ndr.dns.train import train_dns
from ndr.features.dns import (
    DNS_FEATURE_NAMES,
    DNS_LGBM_FEATURES,
    build_dns_snapshots,
)
from ndr.features.dns_baseline import load_dns_profile
from ndr.features.heuristics import dns_guard
from ndr.splits import ordered_split
from ndr.synth.dns import generate_dns_corpus
from ndr.zeek import iter_dns_jsonl

# Every benign DNS family (browsing, update, AV, CDN) needs enough runs to
# land in train, calibration and report under the variant-stratified split.
# 60 benign runs keep >= 200 calibration windows, and F = 8 keeps the
# synthetic report benign FP/day under the 10 FP/day prelab gate. Production
# keeps F = 1 on a corpus spanning >= 2 days.
BENIGN_RUNS = 60
FP_BUDGET_PER_DAY = 8.0


def test_dns_combines_two_components(tmp_path: Path) -> None:
    corpus = tmp_path / "s"
    model = tmp_path / "m"
    generate_dns_corpus(
        corpus, seed=7, benign_runs=BENIGN_RUNS, attack_runs=6
    )

    meta = train_dns(
        ordered_split(corpus),
        model,
        seed=7,
        fp_budget_per_day=FP_BUDGET_PER_DAY,
    )

    assert meta.scorer == "lgbm+heuristic"
    assert meta.features == list(DNS_LGBM_FEATURES)
    for artifact in (
        "lgbm.joblib",
        "calibration_lgbm.npz",
        "calibration_heuristic.npz",
        "dns_baseline.json",
        "metadata.json",
    ):
        assert (model / artifact).is_file()
    assert not (model / "calibrator.joblib").exists()
    assert not (model / "calibration.npz").exists()

    lgbm = joblib.load(model / "lgbm.joblib")
    assert lgbm.n_estimators <= 100
    assert lgbm.num_leaves <= 8
    assert lgbm.min_child_samples >= 5

    assert meta.calibration["lgbm_fp_budget_per_day"] == FP_BUDGET_PER_DAY
    assert meta.calibration["heuristic_fp_budget_per_day"] == FP_BUDGET_PER_DAY
    guard_windows = meta.training["calibration_guard_windows"]
    assert guard_windows <= meta.training["calibration_windows"]
    assert meta.calibration["guard_windows"] == guard_windows
    for component in ("lgbm", "heuristic"):
        assert meta.calibration[f"{component}_n_benign"] == guard_windows
        assert meta.calibration[f"{component}_windows_per_day"] == pytest.approx(
            guard_windows / meta.calibration[f"{component}_days"]
        )
    assert 0.99 < meta.threshold < 1.0


def test_dns_pipeline_end_to_end(tmp_path: Path) -> None:
    synthetic = tmp_path / "synth"
    model = tmp_path / "model"
    detections_path = tmp_path / "detections.jsonl"
    report_path = tmp_path / "report.md"

    generate_dns_corpus(
        synthetic, seed=7, benign_runs=BENIGN_RUNS, attack_runs=6
    )
    split = ordered_split(synthetic)
    metadata = train_dns(
        split,
        model,
        seed=7,
        fp_budget_per_day=FP_BUDGET_PER_DAY,
    )

    assert metadata.features == list(DNS_LGBM_FEATURES)
    assert len(metadata.training["runs"]) == len(split.train)
    assert sorted(metadata.training["calibration_runs"]) == sorted(
        path.name for path in split.calibration
    )
    assert metadata.calibration["lgbm_days"] > 0.0
    assert metadata.calibration["heuristic_days"] > 0.0

    events = score_dns(synthetic, model, detections_path)
    assert events
    for line in detections_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            DetectionEvent.model_validate_json(line)

    alerts = [event for event in events if event.is_alert]
    assert alerts
    baseline = load_dns_profile(model / "dns_baseline.json")
    min_events = int(metadata.training["min_events"])
    features_of: dict[str, dict[str, float]] = {}
    for _, dns_path in discover_runs(synthetic, "dns.jsonl"):
        for snapshot in build_dns_snapshots(
            list(iter_dns_jsonl(dns_path)),
            baseline,
            min_events=min_events,
        ):
            features_of[snapshot.snapshot_id] = snapshot.features
    assert all(dns_guard(features_of[event.snapshot_id]) for event in alerts)
    assert all(event.rarity is not None for event in alerts)
    assert any(
        feature.shap is not None
        for event in alerts
        for feature in event.top_features
    )
    for event in events:
        features = features_of[event.snapshot_id]
        for feature in event.top_features:
            assert feature.value == pytest.approx(features[feature.name])

    summary = build_report(
        detections_path,
        synthetic,
        report_path,
        title="D7 DNS tunneling report (synthetic)",
        target_fp_per_day=10.0,
        run_filename="dns.jsonl",
    )
    assert summary["attack_recall"] == pytest.approx(1.0)
    assert summary["benign_fp_per_day"] <= 10.0
    cdn_report_runs = [
        run_id
        for run_id in summary["runs"]
        if "benign_dns_cdn" in run_id
    ]
    assert cdn_report_runs

    report_text = report_path.read_text(encoding="utf-8")
    assert "D7 DNS tunneling report" in report_text
    assert "attack_dns_slow" in report_text
    assert "FP/day" in report_text


def test_dns_heuristic_only_model_scores_without_lgbm(tmp_path: Path) -> None:
    from ndr.dns.train import train_dns_heuristic
    from ndr.synth.dns import generate_dns_corpus

    corpus = tmp_path / "s"
    model = tmp_path / "m"
    generate_dns_corpus(corpus, seed=7, benign_runs=12, attack_runs=5)

    meta = train_dns_heuristic(
        ordered_split(corpus), model, fp_budget_per_day=500.0
    )

    assert meta.scorer == "heuristic"
    assert not (model / "lgbm.joblib").exists()
    assert not (model / "calibration_lgbm.npz").exists()
    assert (model / "calibration_heuristic.npz").is_file()

    events = score_dns(corpus, model, tmp_path / "d7.jsonl")
    assert events
    assert all(event.top_features for event in events)
    assert all(
        event.top_features[0].shap is not None for event in events if event.is_alert
    )
