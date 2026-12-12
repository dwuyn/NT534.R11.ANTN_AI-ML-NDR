from __future__ import annotations

from pathlib import Path

import json

import joblib
import numpy as np
import pytest

from ndr.features.beacon import BEACON_FEATURE_NAMES
from ndr.features.brute import BRUTE_FEATURE_NAMES
from ndr.features.dns import DNS_FEATURE_NAMES
from ndr.features.lateral import LATERAL_FEATURE_NAMES
from ndr.features.scan import SCAN_FEATURE_NAMES
from ndr.lab import LAB_RESOLVERS, train_lab_models
from ndr.two_component import (
    IFOREST_FILE,
    SUPERVISED_FILE,
    calibration_guard,
    score_two_component,
    snapshots_for_run,
    two_component_p_values,
)
from ndr.features.calibration import BenignCalibrator

from two_component_helpers import (
    BASE_TS,
    RESOLVER,
    build_training_corpus,
    run_snapshots,
    train_detector_fixture,
    write_run,
)

FULL_FEATURES = {
    "D2": SCAN_FEATURE_NAMES,
    "D3": BRUTE_FEATURE_NAMES,
    "D5": BEACON_FEATURE_NAMES,
    "D6": LATERAL_FEATURE_NAMES,
    "D7": DNS_FEATURE_NAMES,
}


def test_lab_train_writes_two_components(tmp_path: Path) -> None:
    meta = train_detector_fixture(tmp_path, detector="D2")

    assert (tmp_path / SUPERVISED_FILE).is_file()
    assert (tmp_path / IFOREST_FILE).is_file()
    assert meta.scorer == "supervised+iforest"
    assert meta.calibration["m"] == 2
    assert meta.calibration_source == "lab"
    assert meta.threshold <= 1.0
    assert 0.0 < meta.calibration["alpha"] <= 0.01


@pytest.mark.parametrize("detector", sorted(FULL_FEATURES))
def test_model_features_are_the_detector_full_list(
    tmp_path: Path, detector: str
) -> None:
    meta = train_detector_fixture(tmp_path, detector=detector)

    assert meta.features == list(FULL_FEATURES[detector])
    assert any(name.startswith("lw") for name in meta.features)
    assert any(name.startswith("l0_") for name in meta.features)


def test_alert_rule_uses_min_of_two_p_values() -> None:
    calibrator_supervised = BenignCalibrator.fit(
        [float(value) for value in range(101)], 1.0, "supervised"
    )
    calibrator_iforest = BenignCalibrator.fit(
        [0.0, 1.0], 1.0, "iforest"
    )
    raw_supervised = np.array([50.0])
    raw_iforest = np.array([10.0])
    p_supervised = calibrator_supervised.p_values(
        raw_supervised, ["row"]
    )[0]
    p_iforest = calibrator_iforest.p_values(raw_iforest, ["row"])[0]

    combined, beyond = two_component_p_values(
        calibrator_supervised,
        calibrator_iforest,
        raw_supervised,
        raw_iforest,
        ["row"],
    )

    assert p_iforest < p_supervised
    assert combined[0] == pytest.approx(
        min(1.0, 2.0 * min(p_supervised, p_iforest))
    )
    assert combined[0] < 1.0
    assert bool(beyond[0]) is False


def test_d7_calibration_excludes_guard_failing_windows(tmp_path: Path) -> None:
    meta = train_detector_fixture(
        tmp_path, detector="D7", sparse_calibration=True
    )

    assert meta.calibration["benign_windows"] > meta.calibration[
        "guard_eligible_windows"
    ]
    guard = calibration_guard("D7")
    assert guard is not None
    assert guard({"unique_subdomains": 5.0}) is False
    assert guard({"unique_subdomains": 10.0}) is True


def test_d6_trains_and_reloads(tmp_path: Path) -> None:
    train_detector_fixture(tmp_path, detector="D6")

    assert (tmp_path / "lateral_baseline.json").is_file()
    supervised = joblib.load(tmp_path / SUPERVISED_FILE)
    iforest = joblib.load(tmp_path / IFOREST_FILE)
    assert supervised is not None
    assert iforest is not None

    attacks_root = tmp_path / "runs"
    snapshots = run_snapshots(
        tmp_path, "D6", "D6-at0", attacks_root
    )
    events = score_two_component(tmp_path, snapshots)
    reloaded = score_two_component(tmp_path, snapshots)

    assert events
    assert all(event.rule.id == "NDR-ML-LATERAL-001" for event in events)
    assert [event.score for event in events] == [
        event.score for event in reloaded
    ]
    assert [event.rarity.p_value for event in events] == [
        event.rarity.p_value for event in reloaded
    ]


def test_d7_drops_resolver_sourced_entities(tmp_path: Path) -> None:
    meta = train_detector_fixture(tmp_path, detector="D7")
    assert meta.features == list(DNS_FEATURE_NAMES)
    assert meta.training["resolvers"] == sorted(LAB_RESOLVERS)

    resolver_run = write_run(
        tmp_path / "runs",
        "D7-resolver",
        "D7",
        kind="benign",
        variant="resolver",
        start=BASE_TS + 900000,
        duration=1800,
        source=RESOLVER,
    )
    assert snapshots_for_run("D7", tmp_path, resolver_run) == []


def test_train_lab_models_wires_d6_from_the_split_manifest(
    tmp_path: Path,
) -> None:
    runs_root = tmp_path / "runs"
    benign, attacks, calibration = build_training_corpus(runs_root, "D6")
    payload = {
        "D6": {
            "train": [path.name for path in benign + attacks],
            "calibration": [path.name for path in calibration],
            "report": [],
        }
    }
    splits = tmp_path / "splits.json"
    splits.write_text(json.dumps(payload), encoding="utf-8")

    manifest = train_lab_models(runs_root, splits, tmp_path / "models")

    assert set(manifest["models"]) == {"lateral"}
    entry = manifest["models"]["lateral"]
    assert entry["detector"] == "D6"
    assert entry["scorer"] == "supervised+iforest"
    model_dir = tmp_path / "models" / "lateral"
    assert (model_dir / "supervised.joblib").is_file()
    assert (model_dir / "iforest.joblib").is_file()
    assert (tmp_path / "models" / "cards" / "lateral.md").is_file()
