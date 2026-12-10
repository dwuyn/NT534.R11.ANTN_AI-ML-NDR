from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ndr.contracts import ModelMetadata
from ndr.reporting.model_card import write_model_card


def test_model_card_renders_scorer_calibration_and_run_ids(tmp_path: Path) -> None:
    model_dir = tmp_path / "model"
    model_dir.mkdir()
    metadata = ModelMetadata(
        model_name="scan_heuristic",
        version="0.1.0",
        created_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        stage="staging",
        feature_set_version="v0.4.0",
        features=["scan_unique_ports", "scan_rate"],
        threshold=0.42,
        normalization={},
        scorer="heuristic",
        calibration={"n_benign": 240.0, "days": 2.0, "alpha": 0.01},
        training={
            "runs": ["train-a", "train-b"],
            "calibration_runs": ["cal-a"],
            "windows": 12,
        },
        metrics={"test_recall": 0.9, "test_fp_per_day": 2.0},
    )
    (model_dir / "metadata.json").write_text(
        metadata.model_dump_json(), encoding="utf-8"
    )
    out = tmp_path / "card.md"
    write_model_card(model_dir, out)

    text = out.read_text(encoding="utf-8")
    assert "scan_heuristic" in text
    assert "0.42" in text
    assert "test_recall" in text
    assert "Scorer: heuristic" in text
    assert "Calibration:" in text
    assert "alpha=0.01" in text
    assert "runs: train-a, train-b" in text
    assert "calibration_runs: cal-a" in text
    assert "Synthetic data only" not in text
