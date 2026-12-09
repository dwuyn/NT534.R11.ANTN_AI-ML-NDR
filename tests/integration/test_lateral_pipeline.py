from pathlib import Path

import joblib
import pytest

from ndr.anomaly.report import build_report
from ndr.contracts import DetectionEvent
from ndr.features.lateral import LATERAL_FEATURE_NAMES
from ndr.lateral.score import score_lateral
from ndr.lateral.train import train_lateral
from ndr.splits import ordered_split
from ndr.synth.lateral import generate_lateral_corpus

# Each synthetic lateral run yields ~6 tumbling 10-minute windows, so the
# calibration quarter needs ~280 benign runs to reach the 200-window floor.
# The quarter then spans ~1.5 days, and F = 50 caps alpha at alpha_max.
# Production keeps F = 0.5 on a corpus spanning >= 2 days.
BENIGN_RUNS = 280
ATTACK_RUNS = 18
FP_BUDGET_PER_DAY = 50.0


def test_lateral_pipeline_end_to_end(tmp_path: Path) -> None:
    synthetic = tmp_path / "synth"
    model = tmp_path / "model"
    detections_path = tmp_path / "detections.jsonl"
    report_path = tmp_path / "report.md"

    generate_lateral_corpus(
        synthetic,
        seed=7,
        benign_runs=BENIGN_RUNS,
        attack_runs=ATTACK_RUNS,
    )
    metadata = train_lateral(
        ordered_split(synthetic),
        model,
        seed=7,
        fp_budget_per_day=FP_BUDGET_PER_DAY,
    )

    assert metadata.scorer == "lgbm"
    assert metadata.features == list(LATERAL_FEATURE_NAMES)
    assert (model / "calibration.npz").is_file()
    assert not (model / "calibrator.joblib").exists()
    assert metadata.calibration["fp_budget_per_day"] == FP_BUDGET_PER_DAY

    lgbm = joblib.load(model / "lgbm.joblib")
    assert lgbm.n_estimators <= 100
    assert lgbm.num_leaves <= 8
    assert lgbm.min_child_samples >= 5

    events = score_lateral(synthetic, model, detections_path)
    assert events
    for line in detections_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            DetectionEvent.model_validate_json(line)

    assert any(event.is_alert for event in events)
    assert any(
        feature.shap is not None
        for event in events
        for feature in event.top_features
    )

    summary = build_report(
        detections_path,
        synthetic,
        report_path,
        title="D6 lateral movement report (synthetic)",
        target_fp_per_day=10.0,
        run_filename="smb_mapping.jsonl",
    )
    assert summary["attack_recall"] == pytest.approx(1.0)
    report_text = report_path.read_text(encoding="utf-8")
    assert "D6 lateral movement report" in report_text
    assert "FP/day" in report_text
