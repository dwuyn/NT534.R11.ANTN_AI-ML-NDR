from __future__ import annotations

from pathlib import Path

from ndr.cli import main
from ndr.contracts import ModelMetadata


def test_default_synth_then_train_succeeds(
    tmp_path: Path, monkeypatch
) -> None:
    """CLI defaults must produce a corpus D1 can calibrate on."""

    monkeypatch.chdir(tmp_path)
    assert main(["synth"]) == 0
    assert main(["train"]) == 0

    metadata = ModelMetadata.model_validate_json(
        (tmp_path / "data" / "model" / "anomaly" / "metadata.json").read_text(
            encoding="utf-8"
        )
    )
    assert metadata.scorer == "iforest"
    assert 0.99 <= metadata.threshold < 1.0
    assert metadata.calibration["days"] >= 0.4
