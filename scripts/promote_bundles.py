"""Assemble a live model root from target-calibrated bundles that passed holdout.

    promote_bundles.py evidence.json models-live

``evidence.json`` maps a detector to its decision::

    {"environment": "pve",
     "detectors": {"D2": {"bundle": "path", "fp_count": 0, "days": 3.0,
                          "recall": [7, 7]}}}

The bundle must be a staging ``zeek-ml-v1`` bundle calibrated on the target,
and its holdout must meet the calibrated false-positive budget and lose no
archived attack run. Nothing else sets ``stage = production``.
"""

import argparse
import json
import shutil
from pathlib import Path

from ndr.contracts import ModelMetadata
from ndr.lab import _write_sha256sums
from ndr.runtime import DETECTOR_MODELS
from ndr.stream.worker import load_models
from ndr.two_component import detector_from_metadata, validate_ml_only

#: Training still writes the pre-ML names; analysts should not read "heuristic"
#: on an alert scored by a learned model.
LIVE_NAMES = {"D2": "scan_ml", "D3": "brute_ml"}


def promote(evidence: dict, out: Path) -> dict[str, Path]:
    if out.exists():
        raise ValueError(f"{out}: output already exists")
    if not evidence["detectors"]:
        raise ValueError("no detector passed; nothing to promote")
    checked = []
    for detector, entry in sorted(evidence["detectors"].items()):
        bundle = Path(entry["bundle"])
        metadata = ModelMetadata.model_validate_json(
            (bundle / "metadata.json").read_text(encoding="utf-8")
        )
        validate_ml_only(bundle, metadata)
        if detector_from_metadata(metadata) != detector:
            raise ValueError(f"{bundle}: not a {detector} bundle")
        if metadata.calibration_source != "target" or metadata.stage != "staging":
            raise ValueError(f"{detector}: need a staging bundle calibrated on target")
        budget = float(metadata.training["fp_budget_per_day"])
        rate = entry["fp_count"] / entry["days"]
        if rate > budget:
            raise ValueError(f"{detector}: {rate:.2f} FP/day exceeds {budget:g}")
        detected, total = entry["recall"]
        if detected != total:
            raise ValueError(f"{detector}: archived recall fell to {detected}/{total}")
        checked.append((detector, bundle, metadata))

    staging = out.with_name(out.name + ".partial")
    shutil.rmtree(staging, ignore_errors=True)
    for detector, bundle, metadata in checked:
        target = staging / DETECTOR_MODELS[detector]
        shutil.copytree(bundle, target)
        promoted = metadata.model_copy(
            update={
                "stage": "production",
                "model_name": LIVE_NAMES.get(detector, metadata.model_name),
            }
        )
        (target / "metadata.json").write_text(
            promoted.model_dump_json(indent=2) + "\n", encoding="utf-8"
        )
    (staging / "MANIFEST.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    _write_sha256sums(staging)
    load_models(staging, ml_only=True)
    staging.rename(out)
    return load_models(out, ml_only=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    models = promote(json.loads(args.evidence.read_text(encoding="utf-8")), args.out)
    print("promoted:", ", ".join(sorted(models)))
