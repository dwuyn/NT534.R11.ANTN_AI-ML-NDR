from __future__ import annotations

import json
from pathlib import Path

import pytest

from ndr.recalibrate import recalibrate_model
from ndr.two_component import score_two_component, snapshots_for_run

from two_component_helpers import train_detector_fixture, write_target_runs


def recalibrate_fixture(
    tmp_path: Path,
    *,
    runs: tuple[str, ...] = ("b1", "b2", "b3"),
    detector: str = "D5",
) -> tuple[Path, dict[str, Path]]:
    model_dir = tmp_path / "model"
    train_detector_fixture(model_dir, detector)

    target_root = tmp_path / "target"
    run_dirs = write_target_runs(target_root, detector, runs)
    out = tmp_path / "recalibrated"
    recalibrate_model(model_dir, run_dirs, out)
    return out, {path.name: path for path in run_dirs}


def test_recalibrate_fits_iforest_on_disjoint_slice(tmp_path: Path) -> None:
    model_dir, run_dirs = recalibrate_fixture(tmp_path, detector="D5")
    meta = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))

    assert meta["calibration_source"] == "target"
    assert meta["training"]["calibration_source"] == "target"
    assert meta["training"]["iforest_runs"] == ["b1"]
    assert meta["training"]["calibration_runs"] == ["b2", "b3"]
    assert meta["training"]["previous_calibration_source"] == "lab"
    assert meta["calibration"]["m"] == 2
    levels = meta["calibration"]["levels"]
    assert set(levels) == {"suspicion", "confirmed"}
    assert levels["suspicion"]["guard_eligible_windows"] > 0
    assert levels["confirmed"]["guard_eligible_windows"] > 0

    snapshots = snapshots_for_run(
        "D5", model_dir, run_dirs["b2"], level="suspicion"
    )
    events = score_two_component(model_dir, snapshots, level="suspicion")
    assert any(
        event.rarity is not None and event.rarity.p_value < 1.0
        for event in events
    )


def test_recalibrate_refuses_a_single_target_run(tmp_path: Path) -> None:
    model_dir = tmp_path / "model"
    train_detector_fixture(model_dir, "D2")
    target = write_target_runs(tmp_path / "target", "D2", ("only",))

    with pytest.raises(ValueError, match=">= 2 target benign runs"):
        recalibrate_model(model_dir, target, tmp_path / "out")


def test_recalibrated_model_reloads_with_same_events(tmp_path: Path) -> None:
    model_dir, run_dirs = recalibrate_fixture(tmp_path, detector="D6")
    snapshots = snapshots_for_run("D6", model_dir, run_dirs["b2"])

    first = score_two_component(model_dir, snapshots)
    second = score_two_component(model_dir, snapshots)

    assert first
    assert [
        (event.score, event.rarity.p_value) for event in first
    ] == [
        (event.score, event.rarity.p_value) for event in second
    ]


def test_recalibrated_d7_keeps_resolver_exclusion(tmp_path: Path) -> None:
    model_dir, _ = recalibrate_fixture(tmp_path, detector="D7")
    meta = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))

    assert meta["training"]["iforest_runs"] == ["b1"]
    assert meta["training"]["calibration_runs"] == ["b2", "b3"]
    assert meta["training"]["resolvers"] == ["10.77.0.30"]
    assert meta["calibration_source"] == "target"


def test_d5_recalibration_rebuilds_target_popularity(tmp_path: Path) -> None:
    model_dir, run_dirs = recalibrate_fixture(tmp_path, detector="D5")
    meta = json.loads((model_dir / "metadata.json").read_text(encoding="utf-8"))
    lab_model = tmp_path / "model"
    run = run_dirs["b2"]

    before = snapshots_for_run(
        "D5", lab_model, run, level="suspicion"
    )
    after = snapshots_for_run("D5", model_dir, run, level="suspicion")
    assert (model_dir / "popularity.json").is_file()

    before_fanout = {
        snapshot.entity.src_ip: snapshot.features["dst_source_fanout"]
        for snapshot in before
    }
    after_fanout = {
        snapshot.entity.src_ip: snapshot.features["dst_source_fanout"]
        for snapshot in after
    }
    assert after_fanout.keys() == before_fanout.keys()
    assert meta["training"]["allowlist"]["popularity_source"] == "target"
    assert meta["training"]["allowlist"]["popularity_runs"] == [
        "b1",
        "b2",
        "b3",
    ]
    assert any(
        after_fanout[source] > before_fanout[source]
        for source in after_fanout
    )
