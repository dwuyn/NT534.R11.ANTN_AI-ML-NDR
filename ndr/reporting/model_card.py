"""Render a Markdown model card from model metadata."""

from __future__ import annotations

import json
from pathlib import Path

from ndr.contracts import ModelMetadata


def _calibration_value(value) -> str:
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return f"{float(value):.6g}"


def _calibration_text(calibration: dict) -> str:
    if not calibration:
        return "—"
    return ", ".join(
        f"{key}={_calibration_value(value)}"
        for key, value in sorted(calibration.items())
    )


def write_model_card(model_dir: Path, out_path: Path) -> None:
    metadata_path = model_dir / "metadata.json"
    if not metadata_path.is_file():
        raise FileNotFoundError(metadata_path)
    metadata = ModelMetadata.model_validate_json(
        metadata_path.read_text(encoding="utf-8")
    )

    lines = [
        f"# Model card: {metadata.model_name}",
        "",
        f"- Version: {metadata.version}",
        f"- Stage: {metadata.stage}",
        f"- Feature set: {metadata.feature_set_version}",
        f"- Scorer: {metadata.scorer or '—'}",
        f"- Threshold: {metadata.threshold:.6g}",
        f"- Calibration: {_calibration_text(metadata.calibration)}",
        f"- Owner: {metadata.owner}",
        "",
        "## Features",
        "",
        ", ".join(metadata.features),
        "",
        "## Training",
        "",
    ]
    for key, value in sorted(metadata.training.items()):
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(item) for item in value)
        lines.append(f"- {key}: {value}")

    lines.extend(["", "## Metrics", "", "| metric | value |", "|---|---:|"])
    if metadata.metrics:
        for key, value in sorted(metadata.metrics.items()):
            lines.append(f"| {key} | {value:.6f} |")
    else:
        lines.append("| — | — |")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")
