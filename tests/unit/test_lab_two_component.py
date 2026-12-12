from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pytest
from two_component_helpers import (
    BASE_TS,
    RESOLVER,
    build_training_corpus,
    run_snapshots,
    train_detector_fixture,
    write_run,
)

from ndr.brute.train import BRUTE_MIN_EVENTS, train_brute
from ndr.dns.train import DNS_MIN_EVENTS, train_dns_heuristic
from ndr.features.beacon import BEACON_FEATURE_NAMES
from ndr.features.brute import BRUTE_FEATURE_NAMES
from ndr.features.calibration import BenignCalibrator
from ndr.features.dns import DNS_FEATURE_NAMES
from ndr.features.lateral import LATERAL_FEATURE_NAMES
from ndr.features.scan import SCAN_FEATURE_NAMES
from ndr.lab import LAB_RESOLVERS, train_lab_detector, train_lab_models
from ndr.splits import RunSplit
from ndr.two_component import (
    IFOREST_FILE,
    SUPERVISED_FILE,
    calibration_guard,
    score_two_component,
    score_two_component_all_levels,
    snapshots_for_run,
    two_component_p_values,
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


def test_lab_d7_guard_follows_its_lowered_min_events(tmp_path: Path) -> None:
    meta = train_detector_fixture(tmp_path, detector="D7")

    assert meta.training["min_events"] == 3
    assert meta.calibration["guard_eligible_windows"] > 0
    lab_guard = calibration_guard(
        "D7", min_events=meta.training["min_events"]
    )
    assert lab_guard is not None
    assert lab_guard({"unique_subdomains": 3.0}) is True
    assert lab_guard({"unique_subdomains": 2.0}) is False
    public_guard = calibration_guard("D7")
    assert public_guard is not None
    assert public_guard({"unique_subdomains": 3.0}) is False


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


def test_d5_keeps_both_levels_and_scores_them(tmp_path: Path) -> None:
    meta = train_detector_fixture(tmp_path, detector="D5")
    levels = meta.calibration["levels"]
    assert set(levels) == {"suspicion", "confirmed"}
    for level in ("suspicion", "confirmed"):
        assert (tmp_path / f"supervised_{level}.joblib").is_file()
        assert (tmp_path / f"iforest_{level}.joblib").is_file()
        assert levels[level]["alpha"] > 0.0

    attack = tmp_path / "runs" / "D5-at0"
    suspicion = snapshots_for_run(
        "D5", tmp_path, attack, level="suspicion"
    )
    confirmed = snapshots_for_run(
        "D5", tmp_path, attack, level="confirmed"
    )
    assert {snapshot.window.size_sec for snapshot in suspicion} == {900}
    assert {snapshot.window.size_sec for snapshot in confirmed} == {3600}

    events = score_two_component_all_levels(
        tmp_path, suspicion + confirmed
    )
    assert {event.window.size_sec for event in events} == {900, 3600}
    assert all(event.rule.id == "NDR-ML-BEACON-001" for event in events)
    assert any(event.is_alert for event in events)


def test_d5_guard_filters_non_emitting_windows() -> None:
    guard = calibration_guard("D5")
    assert guard is not None
    assert guard({"conn_count": 2.0, "lwp_count": 2.0}) is False
    assert guard({"conn_count": 8.0, "lwp_count": 0.0}) is True
    assert guard({"conn_count": 1.0, "lwp_count": 8.0}) is True


def test_alert_boundary_is_min_component_alpha_over_two() -> None:
    from ndr.features.calibration import score_rows

    alpha = 0.01
    calibrator = BenignCalibrator.fit([0.0] * 299 + [1.0], 1.0, "boundary")
    # min(p_sup, p_if) == alpha / 2 -> combined p == alpha -> alert.
    combined = np.array([2.0 * (alpha / 2.0)])
    rows = score_rows(calibrator, combined, 1.0 - alpha, [True])
    assert rows[0].is_alert is True
    # One hair above the boundary no longer alerts.
    above = np.array([2.0 * (alpha / 2.0) * 1.0001])
    rows = score_rows(calibrator, above, 1.0 - alpha, [True])
    assert rows[0].is_alert is False


def _detections(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line
    ]


def test_runtime_dispatch_matches_direct_two_component_scoring(
    tmp_path: Path,
) -> None:
    from ndr.runtime import run_infer

    d2_model = tmp_path / "d2-model"
    d5_model = tmp_path / "d5-model"
    train_detector_fixture(d2_model, "D2")
    train_detector_fixture(d5_model, "D5")

    workdir = tmp_path / "infer"
    run_infer(
        d2_model / "runs",
        workdir,
        {"scan": d2_model},
    )
    run_infer(
        d5_model / "runs",
        workdir / "beacon",
        {"beacon": d5_model},
    )

    direct_d2 = []
    for run_dir in sorted((d2_model / "runs").iterdir()):
        direct_d2.extend(
            score_two_component(
                d2_model,
                snapshots_for_run("D2", d2_model, run_dir),
            )
        )
    runtime_d2 = _detections(workdir / "detections" / "scan.jsonl")
    assert sorted(event["snapshot_id"] for event in runtime_d2) == sorted(
        event.snapshot_id for event in direct_d2
    )

    direct_d5 = []
    meta = json.loads((d5_model / "metadata.json").read_text(encoding="utf-8"))
    for level in meta["calibration"]["levels"]:
        for run_dir in sorted((d5_model / "runs").iterdir()):
            direct_d5.extend(
                score_two_component(
                    d5_model,
                    snapshots_for_run(
                        "D5", d5_model, run_dir, level=level
                    ),
                    level=level,
                )
            )
    runtime_d5 = _detections(
        workdir / "beacon" / "detections" / "beacon.jsonl"
    )
    assert {event["window"]["size_sec"] for event in runtime_d5} == {
        900,
        3600,
    }
    assert sorted(event["snapshot_id"] for event in runtime_d5) == sorted(
        event.snapshot_id for event in direct_d5
    )


def test_legacy_scorer_refuses_component_metadata_without_artifacts(
    tmp_path: Path,
) -> None:
    from ndr.runtime import score_snapshots

    train_detector_fixture(tmp_path, "D2")
    model_dir = tmp_path / "partial"
    model_dir.mkdir()
    (model_dir / "metadata.json").write_text(
        (tmp_path / "metadata.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="component artifacts"):
        score_snapshots(
            "D2",
            tmp_path / "runs",
            model_dir,
            tmp_path / "out.jsonl",
        )


@pytest.mark.parametrize(
    ("detector", "scorer_name", "message"),
    [
        ("D2", "score_scan", "D2 scorer does not support two-component models"),
        ("D3", "score_brute", "D3 scorer does not support two-component models"),
        ("D6", "score_lateral", "D6 scorer does not support two-component models"),
    ],
)
def test_legacy_scorers_refuse_two_component_dirs(
    tmp_path: Path, detector: str, scorer_name: str, message: str
) -> None:
    train_detector_fixture(tmp_path, detector=detector)
    scorers = {
        "score_scan": __import__(
            "ndr.scan.score", fromlist=["score_scan"]
        ).score_scan,
        "score_brute": __import__(
            "ndr.brute.score", fromlist=["score_brute"]
        ).score_brute,
        "score_lateral": __import__(
            "ndr.lateral.score", fromlist=["score_lateral"]
        ).score_lateral,
    }
    with pytest.raises(ValueError, match=message):
        scorers[scorer_name](
            input_dir=tmp_path / "runs",
            model_dir=tmp_path,
            out_path=tmp_path / "out.jsonl",
        )


@pytest.mark.parametrize(
    ("detector", "min_events", "step"),
    [("D3", 1, 240.0), ("D7", 3, 120.0)],
)
def test_lab_training_uses_its_lowered_min_events(
    tmp_path: Path, detector: str, min_events: int, step: float
) -> None:
    runs = tmp_path / "runs"
    benign = [
        write_run(
            runs,
            f"{detector}-bt{index}",
            detector,
            kind="benign",
            variant="browsing",
            start=BASE_TS + index * 40000,
            duration=10800.0,
            step=step,
        )
        for index in range(2)
    ]
    attacks = [
        write_run(
            runs,
            f"{detector}-at{index}",
            detector,
            kind="attack",
            variant=f"variant-{index}",
            start=BASE_TS + 200000 + index * 40000,
            duration=3600.0,
            attack=True,
        )
        for index in range(2)
    ]
    calibration = [
        write_run(
            runs,
            f"{detector}-bc{index}",
            detector,
            kind="benign",
            variant="browsing",
            start=BASE_TS + 400000 + index * 40000,
            duration=10800.0,
            step=step,
        )
        for index in range(2)
    ]
    split = RunSplit(train=benign + attacks, calibration=calibration, report=[])

    meta = train_lab_detector(
        detector, split, tmp_path, fp_budget_per_day=1000.0
    )

    assert meta.training["min_events"] == min_events
    assert meta.training["calibration_windows"] > 0
    assert snapshots_for_run(detector, tmp_path, calibration[0])


@pytest.mark.parametrize(
    ("detector", "trainer", "default"),
    [
        ("D3", train_brute, BRUTE_MIN_EVENTS),
        ("D7", train_dns_heuristic, DNS_MIN_EVENTS),
    ],
)
def test_public_trainers_keep_their_min_events(
    tmp_path: Path, detector: str, trainer, default: int
) -> None:
    runs = tmp_path / "runs"
    benign, attacks, calibration = build_training_corpus(runs, detector)
    split = RunSplit(train=benign + attacks, calibration=calibration, report=[])

    meta = trainer(split, tmp_path / "public")

    assert meta.training["min_events"] == default
