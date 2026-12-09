from __future__ import annotations

from pathlib import Path

import joblib
import pytest

from ndr.anomaly.report import build_report
from ndr.anomaly.train import discover_runs
from ndr.contracts import DetectionEvent
from ndr.dns.score import score_dns
from ndr.dns.train import train_dns
from ndr.features.dns import DNS_FEATURE_NAMES, build_dns_snapshots
from ndr.features.dns_baseline import load_dns_profile
from ndr.features.heuristics import dns_guard
from ndr.splits import ordered_split
from ndr.synth.dns import generate_dns_corpus
from ndr.zeek import iter_dns_jsonl

# The synthetic DNS calibration quarter holds ~2k windows but spans only 1 h,
# so the conformal calibrator needs F >= 50 to resolve the FP budget.
# Production keeps F = 1 on a corpus spanning >= 2 days.
FP_BUDGET_PER_DAY = 50.0


def test_dns_combines_two_components(tmp_path: Path) -> None:
    corpus = tmp_path / "s"
    model = tmp_path / "m"
    generate_dns_corpus(corpus, seed=7, benign_runs=8, attack_runs=6)

    meta = train_dns(
        ordered_split(corpus),
        model,
        seed=7,
        fp_budget_per_day=FP_BUDGET_PER_DAY,
    )

    assert meta.scorer == "lgbm+heuristic"
    assert meta.features == list(DNS_FEATURE_NAMES)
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
    assert 0.99 < meta.threshold < 1.0


def test_dns_pipeline_end_to_end(tmp_path: Path) -> None:
    synthetic = tmp_path / "synth"
    model = tmp_path / "model"
    detections_path = tmp_path / "detections.jsonl"
    report_path = tmp_path / "report.md"

    generate_dns_corpus(synthetic, seed=7, benign_runs=8, attack_runs=6)
    metadata = train_dns(
        ordered_split(synthetic),
        model,
        seed=7,
        fp_budget_per_day=FP_BUDGET_PER_DAY,
    )

    assert metadata.features == list(DNS_FEATURE_NAMES)
    assert len(metadata.training["runs"]) == 7
    assert len(metadata.training["calibration_runs"]) == 2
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

    summary = build_report(
        detections_path,
        synthetic,
        report_path,
        title="D7 DNS tunneling report (synthetic)",
        target_fp_per_day=10.0,
        run_filename="dns.jsonl",
    )
    assert summary["attack_recall"] == pytest.approx(1.0)

    report_text = report_path.read_text(encoding="utf-8")
    assert "D7 DNS tunneling report" in report_text
    assert "attack_dns_slow" in report_text
    assert "FP/day" in report_text
